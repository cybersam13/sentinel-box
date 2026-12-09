import ipaddress
import json
import os
import re
import threading
import time
from datetime import datetime, timezone
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import Request, urlopen


ROOT = Path(__file__).resolve().parent
API_BASE = "https://www.virustotal.com/api/v3"
CACHE_TTL_SECONDS = 900
MAX_REQUEST_BYTES = 4096
INDICATOR_PATHS = {
    "ip": "ip_addresses",
    "domain": "domains",
    "hash": "files",
}
LOOKUP_CACHE = {}
CACHE_LOCK = threading.Lock()


def normalize_indicator(indicator_type, value):
    if not isinstance(indicator_type, str) or indicator_type not in INDICATOR_PATHS:
        raise ValueError("Choose an IP address, domain, or file hash.")
    if not isinstance(value, str) or not value.strip() or len(value) > 253:
        raise ValueError("Enter one indicator value, not a full event or log.")

    value = value.strip()
    if indicator_type == "ip":
        try:
            address = ipaddress.ip_address(value)
        except ValueError as error:
            raise ValueError("Enter a valid IPv4 or IPv6 address.") from error
        if not address.is_global:
            raise ValueError("Only globally routable IP addresses may be looked up.")
        return str(address)

    if indicator_type == "hash":
        if not re.fullmatch(r"(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})", value):
            raise ValueError("Enter a valid MD5, SHA-1, or SHA-256 file hash.")
        return value.lower()

    domain = value.rstrip(".").lower()
    try:
        domain = domain.encode("idna").decode("ascii")
    except UnicodeError as error:
        raise ValueError("Enter a valid internationalized domain name.") from error
    labels = domain.split(".")
    reserved_suffixes = {
        "example", "example.com", "example.net", "example.org",
        "invalid", "localhost", "local", "internal",
        "test", "home", "lan", "home.arpa",
    }
    if (
        len(domain) > 253
        or len(labels) < 2
        or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels)
        or len(labels[-1]) < 2
        or any(domain == suffix or domain.endswith("." + suffix) for suffix in reserved_suffixes)
    ):
        raise ValueError("Enter a public domain name, not a URL or internal/reserved name.")
    return domain


def provider_url(indicator_type, value):
    return f"{API_BASE}/{INDICATOR_PATHS[indicator_type]}/{quote(value, safe='')}"


def gui_url(indicator_type, value):
    gui_paths = {"ip": "ip-address", "domain": "domain", "hash": "file"}
    return f"https://www.virustotal.com/gui/{gui_paths[indicator_type]}/{quote(value, safe='')}"


def cached_result(key):
    with CACHE_LOCK:
        entry = LOOKUP_CACHE.get(key)
        if entry and entry["expires"] > time.monotonic():
            return dict(entry["result"], cached=True)
        LOOKUP_CACHE.pop(key, None)
    return None


def cache_result(key, result):
    with CACHE_LOCK:
        now = time.monotonic()
        expired = [item for item, entry in LOOKUP_CACHE.items() if entry["expires"] <= now]
        for item in expired:
            LOOKUP_CACHE.pop(item, None)
        if len(LOOKUP_CACHE) >= 128:
            LOOKUP_CACHE.pop(next(iter(LOOKUP_CACHE)))
        LOOKUP_CACHE[key] = {"expires": now + CACHE_TTL_SECONDS, "result": result}


def lookup_virustotal(indicator_type, value, api_key):
    key = (indicator_type, value)
    cached = cached_result(key)
    if cached:
        return cached

    request = Request(
        provider_url(indicator_type, value),
        headers={"accept": "application/json", "x-apikey": api_key},
    )
    try:
        with urlopen(request, timeout=12) as response:
            raw = response.read(1_000_001)
    except HTTPError as error:
        if error.code == 404:
            raise LookupError("VirusTotal has no existing report for this indicator.") from error
        if error.code == 429:
            raise RuntimeError("VirusTotal rate limit reached. Wait before trying again.") from error
        if error.code in (401, 403):
            raise RuntimeError("VirusTotal rejected the API key or this account cannot access the report.") from error
        raise RuntimeError(f"VirusTotal request failed with HTTP {error.code}.") from error
    except (URLError, TimeoutError) as error:
        raise RuntimeError("Could not connect to VirusTotal. Check the network and try again.") from error

    if len(raw) > 1_000_000:
        raise RuntimeError("VirusTotal response exceeded the supported size.")
    try:
        payload = json.loads(raw)
        attributes = payload["data"]["attributes"]
        source_stats = attributes.get("last_analysis_stats") or {}
        if not isinstance(source_stats, dict):
            raise RuntimeError("VirusTotal returned an unexpected analysis summary.")
        stats = {
            name: max(0, int(source_stats.get(name, 0)))
            for name in ("malicious", "suspicious", "harmless", "undetected", "timeout")
        }
        reputation = int(attributes.get("reputation", 0))
        analyzed_at = attributes.get("last_analysis_date")
        analyzed_at = (
            datetime.fromtimestamp(int(analyzed_at), timezone.utc).isoformat()
            if analyzed_at
            else None
        )
    except (KeyError, TypeError, ValueError, OverflowError) as error:
        raise RuntimeError("VirusTotal returned an unexpected report format.") from error

    result = {
        "provider": "VirusTotal",
        "indicator_type": indicator_type,
        "indicator": value,
        "last_analysis_stats": stats,
        "reputation": reputation,
        "last_analysis_date": analyzed_at,
        "permalink": gui_url(indicator_type, value),
        "queried_at": datetime.now(timezone.utc).isoformat(),
        "cached": False,
    }
    cache_result(key, result)
    return result


class SentinelHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(ROOT), **kwargs)

    def _send_json(self, status, payload):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _is_local_request(self):
        try:
            parsed_host = urlsplit("//" + self.headers.get("Host", ""))
            host = parsed_host.hostname
            if parsed_host.port not in (None, self.server.server_port):
                return False
            origin = self.headers.get("Origin")
            if host not in ("localhost", "127.0.0.1"):
                return False
            if origin:
                parsed_origin = urlsplit(origin)
                if (
                    parsed_origin.scheme != "http"
                    or parsed_origin.hostname not in ("localhost", "127.0.0.1")
                    or parsed_origin.path not in ("", "/")
                ):
                    return False
                expected_origin_port = self.server.server_port
                if expected_origin_port != 80 and parsed_origin.port != expected_origin_port:
                    return False
                if expected_origin_port == 80 and parsed_origin.port not in (None, 80):
                    return False
            return True
        except ValueError:
            return False

    def do_POST(self):
        if self.path != "/api/intel/lookup":
            self._send_json(404, {"error": "Endpoint not found."})
            return
        if not self._is_local_request():
            self._send_json(403, {"error": "Requests must come from the local Sentinel Lab page."})
            return
        if self.headers.get_content_type() != "application/json":
            self._send_json(415, {"error": "Send a JSON request."})
            return
        try:
            content_length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(400, {"error": "Invalid request size."})
            return
        if content_length <= 0 or content_length > MAX_REQUEST_BYTES:
            self._send_json(413, {"error": "Request is empty or too large."})
            return
        try:
            body = json.loads(self.rfile.read(content_length))
        except (json.JSONDecodeError, UnicodeDecodeError):
            self._send_json(400, {"error": "Request body must be valid JSON."})
            return
        if not isinstance(body, dict) or set(body) != {"type", "value"}:
            self._send_json(400, {"error": "Provide exactly one indicator type and value."})
            return
        try:
            indicator = normalize_indicator(body["type"], body["value"])
        except (KeyError, ValueError) as error:
            self._send_json(400, {"error": str(error)})
            return

        api_key = os.environ.get("VIRUSTOTAL_API_KEY", "").strip()
        if not api_key:
            self._send_json(503, {"error": "Set VIRUSTOTAL_API_KEY in the environment before using live lookups."})
            return
        try:
            result = lookup_virustotal(body["type"], indicator, api_key)
        except LookupError as error:
            self._send_json(404, {"error": str(error)})
            return
        except RuntimeError as error:
            status = 429 if "rate limit" in str(error).lower() else 502
            self._send_json(status, {"error": str(error)})
            return
        self._send_json(200, result)


def main():
    try:
        port = int(os.environ.get("PORT", "8080"))
        if not 1 <= port <= 65535:
            raise ValueError
    except ValueError as error:
        raise SystemExit("PORT must be an integer between 1 and 65535.") from error
    server = ThreadingHTTPServer(("127.0.0.1", port), SentinelHandler)
    print(f"Sentinel Lab running at http://127.0.0.1:{port} (local machine only)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping Sentinel Lab.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()

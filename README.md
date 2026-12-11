# Sentinel box

A portfolio-ready, browser-based SIEM dashboard for security log triage.

## Features

- Ingest JSON or CSV logs by upload, drag-and-drop, paste, or sample data
- Normalize common security log fields from JSON and CSV
- Search and filter event records
- Export normalized events as CSV
- Detect repeated authentication failures, suspicious command execution, and multi-host access
- Create, investigate, reopen, and resolve alerts
- Enable or disable detection rules
- Generate a printable host risk report from ingested events and triggered findings
- Perform on-demand VirusTotal lookups for public IPs, domains, and file hashes
- Persist ingested events in browser local storage
- Responsive security operations interface with dark mode
- Core dashboard works without an account or external API key; live lookups use an optional local backend

## Run locally

From this folder:

```sh
python3 server.py
```

Visit `http://127.0.0.1:8080`. On Windows, run `python server.py` if `python3` is not available. The local server binds to loopback and serves both the app and its optional intelligence endpoint.

## Install and run on Kali Linux

Sentinel box  is a small local web app; it does not need a separate Kali package, Node.js, or a database. 

1. Copy or download the Sentinel box project folder onto your Kali machine. Make sure it includes `server.py`, `index.html`, and the `src` folder.
2. Open a terminal and change into the project directory:

   ```sh
   cd ~/Sentinel-box
   ```

   Replace `~/Sentinel-box` with the directory where you saved the project.
3. Check that Python 3 is installed:

   ```sh
   python3 --version
   ```

   If it is missing, install it with Kali's package manager:

   ```sh
   sudo apt update
   sudo apt install python3
   ```
4. Start Sentinel box:

   ```sh
   python3 server.py
   ```
5. Open `http://127.0.0.1:8080` in the Kali browser. Keep the terminal open while using the app; press `Ctrl+C` in that terminal to stop it.

The core dashboard runs without an API key or internet connection. Optional VirusTotal lookups require internet access and a VirusTotal API key; follow the setup and privacy warning below. Do not expose the API key or submit private or confidential indicators.

### Enable VirusTotal lookups

Live lookups are optional. Obtain a VirusTotal API key, then enter it without echoing it to the terminal and start the server in the same shell:

```sh
read -r -s -p "VirusTotal API key: " VIRUSTOTAL_API_KEY
printf '\n'
export VIRUSTOTAL_API_KEY
python3 server.py
```

In the app, open **Threat intelligence**, enter one indicator, and confirm it is public and non-sensitive before each lookup. The browser sends only that indicator to the local backend; the backend sends the indicator and API key to VirusTotal over HTTPS. Full event records stay in the browser, and the key is not stored in app code or browser storage. Lookups and results are on-demand and are not saved by the app. Clear the shell variable after stopping the server with `unset VIRUSTOTAL_API_KEY`.

**Privacy warning:** VirusTotal states that queried indicators may be scanned and added to its shared dataset. Never submit private/internal IPs, confidential domains, or otherwise sensitive indicators. The backend rejects non-public IPs and internal/reserved domain suffixes, but the user must confirm other indicators are safe to share. API quotas and access depend on the VirusTotal account.

## Supported log fields

The parser recognizes common field names including:

- `timestamp`, `time`, `datetime`, or `@timestamp`
- `host`, `hostname`, or `computer`
- `user`, `username`, `account`, or `user_name`
- `source_ip`, `src_ip`, `ip`, or `source`
- `event`, `event_name`, `action`, or `message`
- `outcome`, `status`, `process`, `command`, or `process_name`

## Deploy to GitHub Pages

1. Create a new repository and push this folder as the repository root.
2. Open **Settings → Pages**.
3. Set **Source** to **GitHub Actions**.
4. The included workflow uploads the static files and publishes the site.

The static GitHub Pages version does not include the local Python backend, so live VirusTotal lookups are available only when running the project locally with `server.py`.

## Portfolio scope

This project demonstrates SIEM concepts and frontend engineering. It is not a production security system: detections and report scores are intentionally simple, the report is based only on imported event data (not a vulnerability scan), browser local storage is not durable event storage, and the dashboard has no authentication, central collection, or server-side correlation. VirusTotal enrichment is an optional manual lookup, not continuous monitoring.

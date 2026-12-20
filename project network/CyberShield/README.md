# Intern Id:CIS489

# CyberShield – Network Packet Sniffer \& Defensive IDS

A Python/Flask educational cybersecurity project for **authorized defensive monitoring**.
It captures IP packet metadata, shows live traffic in a local dashboard, and flags simple
behavioral indicators such as many TCP destination ports or a high packet rate from one source.

## Features

* Live packet metadata: timestamp, source/destination IP, protocol, ports, packet size
* TCP / UDP / ICMP counters
* Heuristic alerts for possible port-scan patterns and unusually high traffic rates
* Local SQLite storage
* CSV export and clear-data control
* Web dashboard bound to `127.0.0.1` only

## Requirements

* Windows 10/11 or Linux
* Python 3.9+
* On Windows, install Npcap from https://npcap.com/#download
* Install Npcap with its WinPcap API-compatible option enabled if Scapy cannot access it.

## Install and run (Windows)

1. Extract the ZIP.
2. Open Command Prompt in the extracted folder.
3. Create a virtual environment (recommended):

```cmd
   py -m venv .venv
   .venv\\\\Scripts\\\\activate
   ```

4. Install packages:

```cmd
   python -m pip install -r requirements.txt
   ```

5. If needed, open Command Prompt as Administrator, then run:

```cmd
   python app.py
   ```

6. Open http://127.0.0.1:5000 in your browser.
7. Press **Start monitoring**. Stop when finished.

## Fix: "No libpcap provider available"

* Confirm Npcap is installed from its official website.
* During installation, enable the WinPcap API-compatible option.
* Restart Windows.
* Check the driver service in an elevated Command Prompt:

```cmd
  sc query npcap
  ```

* Reinstall Scapy in the same Python environment used to run the app:

```cmd
  python -m pip install --upgrade scapy
  ```

* Run the app with the permissions required for packet capture.

## Detection notes

The included rules are basic heuristics, not a production IDS:

* Possible port scan: one source reaches a configured number of distinct TCP destination ports within a short time window.
* High traffic rate: one source exceeds a configured packet count within the rolling window.

These may produce false positives. Thresholds are educational and should be tuned to a controlled lab baseline. Alerts are indicators for investigation, not proof of malicious activity.

## Privacy and safe use

* The app captures IP metadata only and does not inspect or store packet payloads.
* The dashboard listens only on localhost (`127.0.0.1`).
* Use only on your own computer, isolated lab, or a network where you have explicit authorization.
* Do not use this project to intercept other people's private communications.
* No automated blocking, exploitation, credential collection, or offensive actions are included.

## Project structure

* `app.py` – capture engine, heuristic detection, SQLite API, CSV export
* `templates/index.html` – dashboard structure
* `static/style.css` – dashboard styling
* `static/app.js` – dashboard refresh and controls
* `requirements.txt` – dependencies


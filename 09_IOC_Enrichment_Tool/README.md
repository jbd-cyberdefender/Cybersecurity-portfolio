# IOC Enrichment Tool

A Python tool that enriches a list of IP indicators of compromise (IOCs) with
geolocation, ISP, and threat-reputation data, then flags malicious IPs and
generates a report. Built to automate the manual work of checking suspicious
IPs across multiple threat-intel sources.

## What it does
- Reads a list of IPs from a file (`iocs.txt`)
- Enriches each with geolocation + ISP data (ip-api.com)
- Pulls an abuse-confidence score (0–100) from AbuseIPDB
- Flags any IP at or above a configurable threshold as **malicious**
- Outputs to the console, a JSON file, and a human-readable text report

## Example output
8.8.8.8 -> United States (Google LLC) | Score: 0 | ✅ CLEAN
185.220.101.1 -> Germany (Stiftung Erneuerbare Freiheit) | Score: 100 | 🚨 MALICIOUS

1 of 5 IOCs flagged malicious.


## Tech used
- Python 3
- `requests` — API calls
- `python-dotenv` — secure API key handling
- AbuseIPDB API — IP reputation
- ip-api.com — geolocation / ISP

## Setup
1. Install dependencies:

pip install requests python-dotenv

2. Get a free API key from [AbuseIPDB](https://www.abuseipdb.com/).
3. Create a `.env` file in the project folder:

ABUSEIPDB_KEY=your_key_here

4. Add your target IPs to `iocs.txt`, one per line.

## Usage

python enrich.py


## Output
- `report.json` — structured results (machine-readable)
- `report.txt` — human-readable summary report

## Notes
- The malicious threshold is configurable via `MALICIOUS_THRESHOLD`.
- `.env` is git-ignored so API keys never get committed.

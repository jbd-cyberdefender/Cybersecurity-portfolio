# AI-Powered SOC Alert Triage Pipeline

An automated security pipeline that takes a raw security alert, enriches it with
live threat intelligence, uses the **Claude API** to produce a structured triage
verdict (severity, MITRE ATT&CK technique, recommended action), and fires the
result to a Discord channel like a real SOC ticket.

Built to tackle **alert fatigue**. SOC analysts get flooded
with more alerts than they can investigate by hand.

## What it does
1. **Loads** a security alert (JSON)
2. **Enriches** the source IP with:
   - Abuse reputation score (AbuseIPDB)
   - Geolocation + ISP (ip-api.com)
3. **Triages** it with the Claude API — returns a structured JSON verdict:
   - `severity` (Low / Medium / High / Critical)
   - `mitre_technique`
   - `recommended_action`
4. **Notifies** — posts the triage report to a Discord webhook

## Example output
```
========= TRIAGE REPORT =========
Alert:     A-1024 (Brute Force)
Source IP: 185.220.101.1 | Abuse Score: 100
---------------------------------
Severity:  High
MITRE:     T1110.001 - Brute Force: Password Guessing
Action:    Block 185.220.101.1 at the perimeter firewall and review
           web-server-01's SSH logs for any successful login...
=================================
```
*(Delivered to the terminal and a Discord channel.)*

## How it works
```
alert.json → load_alert() → enrich_alert() → get_ai_verdict() → send_notification()
                                 |                  |                    |
                           AbuseIPDB + geo      Claude API          Discord webhook
```
Each stage is its own function, orchestrated by `main()`.

## Tech used
- Python 3
- `requests` — API calls
- `anthropic` — Claude API
- `python-dotenv` — secure key handling
- AbuseIPDB + ip-api.com — IP enrichment
- Discord webhook — notifications

## Setup
1. Install dependencies:
   ```
   pip install requests anthropic python-dotenv
   ```
2. Get API keys: [Anthropic](https://platform.claude.com), [AbuseIPDB](https://www.abuseipdb.com), and a Discord webhook URL.
3. Create a `.env` file:
   ```
   ANTHROPIC_API_KEY=sk-ant-...
   ABUSEIPDB_KEY=...
   DISCORD_WEBHOOK_URL=https://discord.com/api/webhooks/...
   ```
4. Add your alert to `alert.json`.

## Usage
```
python triage.py
```

## Limitations & notes
- This is a lab/portfolio project, not production software.
- The AI **assists** triage — it does not replace an analyst. LLMs can be wrong,
  so a human reviews before acting on any verdict.
- `.env` is git-ignored so API keys are never committed.

## Roadmap
- [ ] VirusTotal enrichment (IPs + file hashes)
- [ ] Pull alerts live from Microsoft Sentinel / Splunk
- [ ] Rich Discord embeds (colored severity cards)

## What I learned

- How to integrate multiple REST APIs (AbuseIPDB, ip-api.com, Claude, Discord) into one pipeline
- Prompt engineering for structured JSON output
- Parsing structured API responses (including multi-block LLM responses)
- Secure secret management with `.env`
- Structuring a multi-stage pipeline as small, composable functions.

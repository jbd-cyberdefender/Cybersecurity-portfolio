import json
import requests
import os
from dotenv import load_dotenv
from anthropic import Anthropic

load_dotenv()

anthropic_key = os.getenv("ANTHROPIC_API_KEY")
abuse_key = os.getenv("ABUSEIPDB_KEY")
webhook_url = os.getenv("DISCORD_WEBHOOK_URL")

client = Anthropic(api_key=anthropic_key)

def get_ai_verdict(alert):
    prompt = f"""You are a senior SOC (Security Operations Center) analyst.
Triage the following security alert and assess how serious it is.

Here is the alert, including threat-intelligence enrichment:
{json.dumps(alert, indent=2)}

Use the enrichment as evidence — especially "abuse_score", where 0 means the
source IP is clean and 100 means it is known-malicious.

Respond with ONLY a valid JSON object — no explanation, no markdown, no code
fences — using exactly these fields:
{{
  "severity": "one of: Low, Medium, High, Critical",
  "mitre_technique": "the most likely MITRE ATT&CK technique (ID and name)",
  "recommended_action": "one sentence: the recommended next step for the analyst"
}}"""

    response = client.messages.create(
        model="claude-haiku-5-5",
        max_tokens=500,
        messages=[{"role": "user", "content": prompt}]
    )
        # The response may include a thinking block first — grab the text block.
    for block in response.content:
        if block.type == "text":
            text = block.text
            return json.loads(text)

def load_alert(filename):
    with open(filename) as f:
        return json.load(f)

def enrich_alert(alert):
    ip = alert["source_ip"]
    score = get_abuse_score(ip)
    geo = get_geo(ip)

    alert["enrichment"] = {
        "abuse_score": score,
        "country": geo["country"],
        "isp": geo["isp"]
    }

    return alert

def get_abuse_score(ip):
    response = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": abuse_key, "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": 90},
        )
    return response.json()["data"]["abuseConfidenceScore"]

def get_geo(ip):
    data = requests.get(f"http://ip-api.com/json/{ip}").json()
    return{
            "country": data.get("country", "Unknown"),
            "city": data.get("city", "Unknown"),
            "isp": data.get("isp", "Unknown"),
        }

def send_notification(alert, verdict):
    message = f"""========= FINAL TRIAGE REPORT =========
    Alert:     {alert['alert_id']} ({alert['event_type']})
    Source IP: {alert['source_ip']} | Abuse Score: {alert['enrichment']['abuse_score']}
    ---------------------------------
    Severity:  {verdict['severity']}
    MITRE:     {verdict['mitre_technique']}
    Action:    {verdict['recommended_action']}
        """   

    requests.post(webhook_url, json={"content": message})   # (the pattern I gave you)
    print("Notification sent.")
    

def main():
    alert = load_alert("alert.json")
    enriched = enrich_alert(alert)
    verdict = get_ai_verdict(enriched)   # 
    send_notification(enriched, verdict)
    print(verdict)

    print("========= TRIAGE REPORT =========")
    print(f"Alert:     {alert['alert_id']} ({alert['event_type']})")
    print(f"Source IP: {alert['source_ip']} | Abuse Score: {alert['enrichment']['abuse_score']}")
    print("---------------------------------")
    print(f"Severity:  {verdict['severity']}")
    print(f"MITRE:     {verdict['mitre_technique']}")
    print(f"Action:    {verdict['recommended_action']}")
    print("=================================")


if __name__ == "__main__":
    main()

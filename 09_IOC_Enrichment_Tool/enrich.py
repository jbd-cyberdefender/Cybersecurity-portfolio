import requests
import time
import os 
import json
from dotenv import load_dotenv

load_dotenv()
api_key = os.getenv("ABUSEIPDB_KEY")
MALICIOUS_THRESHOLD = 50
IOC_FILES = "iocs.txt"

#Stage 4 - is_malicious

def load_iocs(filename):
    iocs = []
    with open(filename) as f: #Opens file
        for line in f:    #Loops through file
            ip = line.strip() # Strips each line
            if ip: # Skips blank lines
                iocs.append(ip)
    return iocs

def get_abuse_score(ip):
    response = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": api_key, "Accept": "application/json"},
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

def is_malicious(score):
    return score >= MALICIOUS_THRESHOLD

def enrich_ip(ip):
    """Combine geo + reputation into one clean record for a single IP."""
    geo = get_geo(ip)
    score = get_abuse_score(ip)
    return {
        "ip": ip,
        "country": geo["country"],
        "city": geo["city"],
        "isp": geo["isp"],
        "score": score,
        "malicious": is_malicious(score),
    }


def main():
    iocs = load_iocs(IOC_FILES)
    print(f"Loaded {len(iocs)} IOCs\n")

    results = []
    for ip in iocs:
        try:
            record = enrich_ip(ip)
            results.append(record)

            label = "🚨 MALICIOUS" if record["malicious"] else "✅ CLEAN"
            print(f"{record['ip']} -> {record['country']} ({record['isp']}) "
                  f"| Score: {record['score']} | {label}")
        except requests.exceptions.RequestException as e:
            print(f"Error for {ip}: {e}")
    with open("report.txt", "w") as f:
        f.write("---------- FINAL REPORT ----------\n")
        for result in results:
            label = "MALICIOUS" if result["malicious"] else "CLEAN"
            f.write(
                f"IP: {result['ip']}, country: {result['country']}, "
                f"city: {result['city']}, isp: {result['isp']} "
                f"| Score: {result['score']} | {label}\n"
            )
        malicious = [r for r in results if r["malicious"]]
        f.write(f"\n{len(malicious)} of {len(results)} IOCs flagged malicious.\n")


if __name__ == "__main__":

    main()
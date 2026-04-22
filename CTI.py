import requests
import re
import pandas as pd
from datetime import datetime

# -----------------------------
# CONFIG
# -----------------------------
THREAT_FEEDS = [
    "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
    "https://rules.emergingthreats.net/blockrules/compromised-ips.txt"
]

HEADERS = {"User-Agent": "CTI-Miner/1.0"}

# -----------------------------
# FETCH THREAT DATA
# -----------------------------
def fetch_feed(url):
    try:
        response = requests.get(url, headers=HEADERS, timeout=10)
        if response.status_code == 200:
            return response.text
    except Exception as e:
        print(f"[ERROR] Failed to fetch {url}: {e}")
    return ""

# -----------------------------
# EXTRACT IOCs
# -----------------------------
def extract_iocs(data):
    ip_pattern = r"(?:\d{1,3}\.){3}\d{1,3}"
    domain_pattern = r"(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}"

    ips = re.findall(ip_pattern, data)
    domains = re.findall(domain_pattern, data)

    return list(set(ips)), list(set(domains))

# -----------------------------
# CVE LOOKUP (NVD API)
# -----------------------------
def fetch_cve_data(keyword):
    url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch={keyword}"
    try:
        response = requests.get(url, timeout=10)
        if response.status_code == 200:
            data = response.json()
            cves = []
            for item in data.get("vulnerabilities", [])[:5]:
                cve_id = item["cve"]["id"]
                severity = item["cve"].get("metrics", {})
                cves.append(cve_id)
            return cves
    except:
        pass
    return []

# -----------------------------
# THREAT INTELLIGENCE PROCESSING
# -----------------------------
def process_threat_data():
    all_ips = []
    all_domains = []

    print("[+] Fetching Threat Feeds...")
    for feed in THREAT_FEEDS:
        data = fetch_feed(feed)
        ips, domains = extract_iocs(data)
        all_ips.extend(ips)
        all_domains.extend(domains)

    all_ips = list(set(all_ips))
    all_domains = list(set(all_domains))

    print(f"[+] Extracted {len(all_ips)} IPs and {len(all_domains)} domains")

    return all_ips, all_domains

# -----------------------------
# SAVE REPORT
# -----------------------------
def save_report(ips, domains):
    df = pd.DataFrame({
        "Type": ["IP"] * len(ips) + ["Domain"] * len(domains),
        "Value": ips + domains,
        "Timestamp": datetime.now()
    })

    filename = f"cti_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
    df.to_csv(filename, index=False)

    print(f"[+] Report saved: {filename}")

# -----------------------------
# ALERTING SYSTEM
# -----------------------------
def generate_alerts(ips):
    print("\n[!] Generating Alerts...")
    suspicious = ips[:5]  # sample

    for ip in suspicious:
        print(f"[ALERT] Suspicious IP Detected: {ip}")

# -----------------------------
# MAIN
# -----------------------------
def main():
    ips, domains = process_threat_data()

    # CVE enrichment example
    print("\n[+] Fetching CVE Data for 'apache'...")
    cves = fetch_cve_data("apache")
    print("Recent CVEs:", cves)

    save_report(ips, domains)
    generate_alerts(ips)


if __name__ == "__main__":
    main()
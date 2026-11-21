import argparse
import csv
import os
import time
import requests
from dotenv import load_dotenv

load_dotenv()

ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY")
VT_API_KEY = os.getenv("VT_API_KEY")

if not ABUSEIPDB_API_KEY:
    raise ValueError("[!] Error: ABUSEIPDB_API_KEY not found in .env file")


def load_iocs(filepath):
    """Reads a text file and extracts a list of (IP, Campaign) tuples."""
    iocs = []
    try:
        with open(filepath, "r", encoding="utf-8") as file:
            for line in file:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                parts = line.split("#", 1)
                ip = parts[0].strip()
                campaign = parts[1].strip() if len(parts) > 1 else "Unclassified"
                if ip:
                    iocs.append((ip, campaign))
        print(f"[*] Successfully loaded {len(iocs)} IoCs from {filepath}")
        return iocs
    except FileNotFoundError:
        print(f"[!] Error: File {filepath} not found.")
        return []


def check_ip_reputation(ip):
    """Queries the AbuseIPDB API for the reputation of an IP address."""
    url = "https://api.abuseipdb.com/api/v2/check"
    querystring = {"ipAddress": ip, "maxAgeInDays": "90"}
    headers = {"Accept": "application/json", "Key": ABUSEIPDB_API_KEY}

    try:
        response = requests.get(url, headers=headers, params=querystring, timeout=10)
        response.raise_for_status()
        return response.json().get("data", {})
    except requests.exceptions.RequestException as e:
        print(f"[!] AbuseIPDB error for IP {ip}: {e}")
        return None


def get_asn_info(ip):
    """Queries ip-api.com (no API key required) to retrieve the ASN."""
    url = f"http://ip-api.com/json/{ip}?fields=status,as,org"
    try:
        response = requests.get(url, timeout=10)
        response.raise_for_status()
        data = response.json()
        if data.get("status") == "success":
            as_field = data.get("as", "Unknown")
            return as_field.split(" ")[0] if as_field else "Unknown"
        return "Unknown"
    except requests.exceptions.RequestException as e:
        print(f"[!] ASN lookup error for IP {ip}: {e}")
        return "Unknown"


def check_virustotal(ip):
    """Queries VirusTotal API v3 for IP analysis stats."""
    if not VT_API_KEY:
        return {
            "vt_malicious": "N/A",
            "vt_suspicious": "N/A",
            "vt_harmless": "N/A",
            "vt_as_owner": "N/A",
            "vt_reputation": "N/A",
        }

    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
    headers = {"accept": "application/json", "x-apikey": VT_API_KEY}

    try:
        response = requests.get(url, headers=headers, timeout=15)
        if response.status_code == 429:
            print(f"[!] VirusTotal rate limit (429) hit for {ip}. Waiting 60s...")
            time.sleep(60)
            response = requests.get(url, headers=headers, timeout=15)

        response.raise_for_status()
        attrs = response.json().get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})

        return {
            "vt_malicious": stats.get("malicious", 0),
            "vt_suspicious": stats.get("suspicious", 0),
            "vt_harmless": stats.get("harmless", 0),
            "vt_as_owner": attrs.get("as_owner", "Unknown"),
            "vt_reputation": attrs.get("reputation", 0),
        }
    except requests.exceptions.RequestException as e:
        print(f"[!] VirusTotal error for IP {ip}: {e}")
        return {
            "vt_malicious": "Error",
            "vt_suspicious": "Error",
            "vt_harmless": "Error",
            "vt_as_owner": "Error",
            "vt_reputation": "Error",
        }


def export_triage_csv(results, filename="triage_report.csv"):
    """Exports the enriched threat intelligence data to a CSV file."""
    headers = [
        "IP_Address",
        "Campaign",
        "Abuse_Score",
        "Total_Reports",
        "Country",
        "ASN",
        "ISP",
        "Usage_Type",
        "Domain",
        "VT_Malicious",
        "VT_Suspicious",
        "VT_Harmless",
        "VT_Reputation",
        "VT_AS_Owner",
    ]

    try:
        with open(filename, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(headers)

            for row in results:
                writer.writerow([
                    row["ip"],
                    row["campaign"],
                    row["score"],
                    row["total_reports"],
                    row["country"],
                    row["asn"],
                    row["isp"],
                    row["usage_type"],
                    row["domain"],
                    row["vt_malicious"],
                    row["vt_suspicious"],
                    row["vt_harmless"],
                    row["vt_reputation"],
                    row["vt_as_owner"],
                ])
        print(f"\n[+] Enriched triage report successfully exported to {filename}")
    except Exception as e:
        print(f"[!] CSV Export Error: {e}")


def parse_args():
    parser = argparse.ArgumentParser(description="Threat Intelligence IoC Enrichment")
    parser.add_argument("--input", default="alerts.txt", help="Path to IoC input file")
    parser.add_argument("--output", default="triage_report.csv", help="Path to output CSV")
    parser.add_argument("--no-vt", action="store_true", help="Skip VirusTotal lookups")
    return parser.parse_args()


if __name__ == "__main__":
    args = parse_args()
    suspicious_iocs = load_iocs(args.input)
    triage_results = []

    use_vt = bool(VT_API_KEY) and not args.no_vt
    if not VT_API_KEY and not args.no_vt:
        print("[!] VT_API_KEY not found in .env; skipping VirusTotal enrichment.")

    print("\n[*] Starting automated threat intelligence enrichment...")
    for idx, (ip, campaign) in enumerate(suspicious_iocs):
        abuse_data = check_ip_reputation(ip)
        asn = get_asn_info(ip)

        if use_vt:
            vt_data = check_virustotal(ip)
        else:
            vt_data = {
                "vt_malicious": "N/A",
                "vt_suspicious": "N/A",
                "vt_harmless": "N/A",
                "vt_as_owner": "N/A",
                "vt_reputation": "N/A",
            }

        if abuse_data:
            enriched = {
                "ip": abuse_data.get("ipAddress", ip),
                "campaign": campaign,
                "score": abuse_data.get("abuseConfidenceScore", "N/A"),
                "total_reports": abuse_data.get("totalReports", 0),
                "country": abuse_data.get("countryCode", "Unknown"),
                "asn": asn,
                "isp": abuse_data.get("isp", "Unknown"),
                "usage_type": abuse_data.get("usageType", "Unknown"),
                "domain": abuse_data.get("domain", "Unknown"),
                **vt_data,
            }
            triage_results.append(enriched)
            print(
                f"[+] {enriched['ip']} | Abuse: {enriched['score']}% "
                f"| {enriched['country']} | {enriched['asn']} | {enriched['isp']} "
                f"| VT Mal/Susp: {enriched['vt_malicious']}/{enriched['vt_suspicious']}"
            )

        # Respect free-tier rate limits when querying VirusTotal (4 req/min)
        if use_vt and idx < len(suspicious_iocs) - 1:
            time.sleep(16)
        else:
            time.sleep(1.5)

    if triage_results:
        export_triage_csv(triage_results, filename=args.output)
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


def refang(indicator):
    """Restores defanged IoCs (e.g., '[.]', 'hxxps://') for API lookups."""
    return (
        indicator.strip()
        .replace("[.]", ".")
        .replace("hxxps://", "https://")
        .replace("hxxp://", "http://")
    )


def load_iocs(filepath):
    """Reads alerts.txt and extracts (IP, Campaign, Source_Lab) tuples."""
    iocs = []
    try:
        with open(filepath, "r", encoding="utf-8") as file:
            for line in file:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                parts = line.split("#", 1)
                ip = refang(parts[0])
                campaign = parts[1].strip() if len(parts) > 1 else "Unclassified"
                if ip:
                    iocs.append((ip, campaign, "Phishing"))
        print(f"[*] Loaded {len(iocs)} Phishing IP IoCs from {filepath}")
        return iocs
    except FileNotFoundError:
        print(f"[!] Error: File {filepath} not found.")
        return []


def load_malware_csvs(csv_paths):
    """Reads unified malware-triage-lab iocs.csv files and separates ipv4 and domain IoCs."""
    ip_iocs = []
    domain_iocs = []

    for path in csv_paths:
        try:
            with open(path, "r", encoding="utf-8") as f:
                reader = csv.DictReader(f)
                for row in reader:
                    ioc_type = (row.get("indicator_type") or "").strip().lower()
                    value = refang(row.get("value") or "")
                    case_id = (row.get("case_id") or "Malware").strip()
                    role = (row.get("role") or "Unclassified").strip()
                    label = f"{case_id}: {role}"

                    if not value:
                        continue
                    if ioc_type == "ipv4":
                        ip_iocs.append((value, label, "Malware"))
                    elif ioc_type == "domain":
                        domain_iocs.append((value, case_id, role))
            print(f"[*] Loaded Malware CSV: {path}")
        except FileNotFoundError:
            print(f"[!] Error: Malware CSV {path} not found.")

    print(f"[*] Extracted {len(ip_iocs)} Malware IPs and {len(domain_iocs)} Malware Domains")
    return ip_iocs, domain_iocs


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


def check_virustotal_ip(ip):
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
        print(f"[!] VirusTotal IP error for {ip}: {e}")
        return {
            "vt_malicious": "Error",
            "vt_suspicious": "Error",
            "vt_harmless": "Error",
            "vt_as_owner": "Error",
            "vt_reputation": "Error",
        }


def check_virustotal_domain(domain):
    """Queries VirusTotal API v3 for Domain analysis stats."""
    if not VT_API_KEY:
        return {
            "vt_malicious": "N/A",
            "vt_suspicious": "N/A",
            "vt_harmless": "N/A",
            "vt_reputation": "N/A",
            "registrar": "N/A",
        }

    url = f"https://www.virustotal.com/api/v3/domains/{domain}"
    headers = {"accept": "application/json", "x-apikey": VT_API_KEY}

    try:
        response = requests.get(url, headers=headers, timeout=15)
        if response.status_code == 429:
            print(f"[!] VirusTotal rate limit (429) hit for {domain}. Waiting 60s...")
            time.sleep(60)
            response = requests.get(url, headers=headers, timeout=15)

        response.raise_for_status()
        attrs = response.json().get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})

        return {
            "vt_malicious": stats.get("malicious", 0),
            "vt_suspicious": stats.get("suspicious", 0),
            "vt_harmless": stats.get("harmless", 0),
            "vt_reputation": attrs.get("reputation", 0),
            "registrar": attrs.get("registrar", "Unknown"),
        }
    except requests.exceptions.RequestException as e:
        print(f"[!] VirusTotal Domain error for {domain}: {e}")
        return {
            "vt_malicious": "Error",
            "vt_suspicious": "Error",
            "vt_harmless": "Error",
            "vt_reputation": "Error",
            "registrar": "Error",
        }


def export_ip_csv(results, filename="triage_report.csv"):
    """Exports enriched IP threat intelligence data (Phishing + Malware) to CSV."""
    headers = [
        "IP_Address",
        "Source_Lab",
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

    with open(filename, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(headers)
        for row in results:
            writer.writerow([
                row["ip"],
                row["source_lab"],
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
    print(f"\n[+] Enriched IP triage report exported to {filename}")


def export_domain_csv(results, filename="domains_report.csv"):
    """Exports enriched Malware domain intelligence data to a separate CSV."""
    headers = [
        "Domain",
        "Case_ID",
        "Role",
        "VT_Malicious",
        "VT_Suspicious",
        "VT_Harmless",
        "VT_Reputation",
        "Registrar",
    ]

    with open(filename, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(headers)
        for row in results:
            writer.writerow([
                row["domain"],
                row["case_id"],
                row["role"],
                row["vt_malicious"],
                row["vt_suspicious"],
                row["vt_harmless"],
                row["vt_reputation"],
                row["registrar"],
            ])
    print(f"[+] Enriched Domain triage report exported to {filename}")


def parse_args():
    parser = argparse.ArgumentParser(description="Threat Intelligence IoC Enrichment")
    parser.add_argument("--input", default="alerts.txt", help="Path to Phishing IP file")
    parser.add_argument(
        "--malware-csv",
        nargs="*",
        default=[],
        help="One or more malware-triage-lab iocs.csv files",
    )
    parser.add_argument("--output", default="triage_report.csv", help="Output CSV for IPs")
    parser.add_argument(
        "--domains-output",
        default="domains_report.csv",
        help="Output CSV for Malware domains",
    )
    parser.add_argument("--no-vt", action="store_true", help="Skip VirusTotal lookups")
    return parser.parse_args()


if __name__ == "__main__":
    args = parse_args()
    ip_iocs = load_iocs(args.input)
    domain_iocs = []

    if args.malware_csv:
        mal_ips, mal_domains = load_malware_csvs(args.malware_csv)
        ip_iocs.extend(mal_ips)
        domain_iocs.extend(mal_domains)

    use_vt = bool(VT_API_KEY) and not args.no_vt
    if not VT_API_KEY and not args.no_vt:
        print("[!] VT_API_KEY not found in .env; skipping VirusTotal enrichment.")

    # 1. Enrich IPs (Phishing + Malware)
    ip_results = []
    print("\n[*] Starting IP enrichment...")
    for idx, (ip, campaign, source_lab) in enumerate(ip_iocs):
        abuse_data = check_ip_reputation(ip)
        asn = get_asn_info(ip)
        vt_data = check_virustotal_ip(ip) if use_vt else {
            "vt_malicious": "N/A", "vt_suspicious": "N/A",
            "vt_harmless": "N/A", "vt_as_owner": "N/A", "vt_reputation": "N/A",
        }

        if abuse_data:
            enriched = {
                "ip": abuse_data.get("ipAddress", ip),
                "source_lab": source_lab,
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
            ip_results.append(enriched)
            print(
                f"[+] [{source_lab}] {enriched['ip']} | Abuse: {enriched['score']}% "
                f"| {enriched['country']} | {enriched['asn']} "
                f"| VT Mal/Susp: {enriched['vt_malicious']}/{enriched['vt_suspicious']}"
            )

        if use_vt and (idx < len(ip_iocs) - 1 or domain_iocs):
            time.sleep(16)
        else:
            time.sleep(1.5)

    if ip_results:
        export_ip_csv(ip_results, filename=args.output)

    # 2. Enrich Malware Domains (VirusTotal)
    domain_results = []
    if domain_iocs and use_vt:
        print("\n[*] Starting Malware Domain enrichment (VirusTotal)...")
        for idx, (domain, case_id, role) in enumerate(domain_iocs):
            vt_dom = check_virustotal_domain(domain)
            enriched_dom = {
                "domain": domain,
                "case_id": case_id,
                "role": role,
                **vt_dom,
            }
            domain_results.append(enriched_dom)
            print(
                f"[+] [{case_id}] {domain} | VT Mal/Susp: "
                f"{enriched_dom['vt_malicious']}/{enriched_dom['vt_suspicious']} "
                f"| Rep: {enriched_dom['vt_reputation']}"
            )
            if idx < len(domain_iocs) - 1:
                time.sleep(16)

        export_domain_csv(domain_results, filename=args.domains_output)
# Threat Intelligence Triage Automation

![Python](https://img.shields.io/badge/Python-3.x-0052cc?style=flat-square&labelColor=black)
![Status](https://img.shields.io/badge/Status-Active-0052cc?style=flat-square&labelColor=black)
![Focus](https://img.shields.io/badge/Focus-SOC_Automation_%26_TI-1a0066?style=flat-square&labelColor=black)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE_ATT%26CK-T1566-4A0028?style=flat-square&labelColor=black)

## 🔹 Project Overview: Engineering SOC Automation
In modern Security Operations Centers (SOC), analysts face significant alert fatigue. By applying software engineering principles and REST API integration to defensive operations, this project automates the enrichment of Indicators of Compromise (IoCs). The Python-based tool extracts network artefacts, resolves Autonomous System Numbers (ASNs), queries threat intelligence feeds (**AbuseIPDB** and **VirusTotal API v3**), and exports structured triage data for reporting and visualisation.

## 🔹 Real-World Integration: Phishing Incident Response
This tool does not operate on theoretical data. It is integrated directly with my 🔗 [Phishing Incident Response Lab](https://github.com/magda-uk/phishing-incident-response-lab/blob/main/README.md) as part of an end-to-end SecOps workflow.
The 18 IPs analysed in `alerts.txt` were extracted from raw `.eml` headers of real-world phishing, clustering, and graymail campaigns targeting my inboxes (10 initial baseline IPs plus 8 Nov–Dec 2026 cluster additions), including:
- **Brand Impersonation:** Mercadona (Waves 1–3), TREXIPTV (ES & FR), Adeslas, El Corte Inglés, DHL, and Optics email marketing graymail.
- **Financial & Service Lures:** Santander/inFakt invoice phishing, Motor Finance (MIME evasion & Bayesian poisoning), Advance-Fee Fraud (419), NHS Medicare credential harvesting, and UK TV Licensing (Amazon SES).

## 🔹 Threat Intelligence Findings: The Cloud Evasion Paradox
Cross-correlating **AbuseIPDB**, **ASN lookups**, and **VirusTotal** across 18 extracted origin IPs confirmed a consistent evasion pattern: **all 18 IPs scored `0%` on AbuseIPDB and `0` malicious detections on VirusTotal**, while **5 IPs logged a combined `7` suspicious detections** (`141.94.247.208` [1], `156.70.89.50` [1], `45.148.103.43` [1], `178.104.185.22` [2], and `45.82.13.142` [2]).

Rather than a detection gap, this reflects how threat actors blend into legitimate infrastructure:
1. **Cloud & VPS Infrastructure Abuse (`DE`, `FR`, `US`, `CA`, `NL`, `AE`):** Campaigns relied heavily on hosting/cloud providers—led by **Hetzner Online GmbH** (`AS24940`, 8 IPs), **OVH SAS** (`AS16276`, 3 IPs, including `141.94.247.208` and `51.195.117.97`), **Global Connectivity Solutions LLP** (`AS215540`, 2 IPs across `CA` and `NL`), **Oracle Corporation** (`AS31898`), and **System In Place** (`AS398493`). Several VPS nodes (`0/0/0` in VT) show no prior reputation baseline, consistent with disposable or freshly rotated infrastructure.
2. **Abuse of Legitimate Sending & CDN Services (`US`, `FI`):** Attackers leveraged **Cloudflare** (`AS13335`), **Bird.com** (`AS23528`), and **Google LLC** (`AS15169`). Notably, `209.85.220.41` (*419 Scam*) recorded `186` AbuseIPDB reports and a `-36` VirusTotal reputation score while remaining at `0%` AbuseIPDB confidence and `0` VT malicious flags.

**Conclusion:** Static IP reputation alone is insufficient for modern phishing triage. Automated IP enrichment and ASN correlation must be paired with header/MIME inspection, URL/domain analysis, and payload detonation.

## 🔹 SOC Visualization & Triage Reporting
`threat_intel.py` exports enriched IoC records (`IP_Address`, `Campaign`, `Abuse_Score`, `Total_Reports`, `Country`, `ASN`, `ISP`, `Usage_Type`, `Domain`, and VirusTotal metrics) into `triage_report.csv` for downstream analysis and Power BI visualisations.

![Geographic Threat Map](images/mapa-amenazas.png)
*(Geographic distribution of 18 enriched origin IPs showing nodes across Germany, the United States, France, Canada, the Netherlands, Finland, and UAE).*

## 🔹 Future Enhancements
- **Domain, URL & Hash Enrichment:** Extend VirusTotal lookups beyond IP addresses to inspect phishing URLs, redirected domains, and HTML/attachment hashes.
- **Automated Alerting & SIEM/SOAR Forwarding:** Filter high-signal correlations (e.g., non-zero VT detections or repeated ASNs) and push structured alerts into a SIEM or ticketing workflow.

## 🔹 Connect with me

> **Author:** Magda Dominguez  
> **Focus:** Blue Team Operations | SOC Investigations | Logistics-to-SOC Analytical Mindset  
> 
> [![LinkedIn](https://img.shields.io/badge/Connect-LinkedIn-0A66C2?style=flat-square&logo=linkedin&logoColor=white&labelColor=111827)](https://www.linkedin.com/in/magda-d-infosec) [![GitHub](https://img.shields.io/badge/Portfolio-GitHub-1A1B27?style=flat-square&logo=github&logoColor=white&labelColor=111827)](https://github.com/magda-uk)

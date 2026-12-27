# Threat Intelligence Triage Automation

![Python](https://img.shields.io/badge/Python-3.x-0052cc?style=flat-square&labelColor=black)
![Power BI](https://img.shields.io/badge/Power%20BI-Visualisation-F2C811?style=flat-square&labelColor=black)
![Focus](https://img.shields.io/badge/Focus-SOC_Automation_%26_TI-1a0066?style=flat-square&labelColor=black)
![MITRE ATT&CK](https://img.shields.io/static/v1?label=MITRE%20ATT%26CK&message=T1566%20·%20T1583%20·%20T1071&color=4A0028&style=flat-square&labelColor=black)

## 🔹 Project Overview: Engineering SOC Automation
In modern Security Operations Centres (SOC), analysts face significant alert fatigue. By applying software engineering principles and REST API integration to defensive operations, this project automates the enrichment of Indicators of Compromise (IoCs). The Python-based tool extracts network artefacts, resolves Autonomous System Numbers (ASNs), queries threat intelligence feeds (**AbuseIPDB** and **VirusTotal API v3**), and exports structured triage data for reporting and visualisation.

## 🔹 Real-World Integration: Phishing & Malware Labs
This tool does not operate on synthetic test data. It acts as the automated enrichment hub connecting my live investigation labs into a single SecOps workflow:

- **🔗 [Phishing Incident Response Lab](https://github.com/magda-uk/phishing-incident-response-lab/blob/main/README.md) (`alerts.txt`):** 18 origin IPs extracted from raw `.eml` headers of real-world phishing, clustering, and graymail campaigns targeting my inboxes (10 initial baseline IPs plus 8 Nov–Dec 2026 cluster additions), including:
  - **Brand Impersonation:** Mercadona (Waves 1–3), TREXIPTV (ES & FR), Adeslas, El Corte Inglés, DHL, and Optics email marketing graymail.
  - **Financial & Service Lures:** Santander/inFakt invoice phishing, Motor Finance (MIME evasion & Bayesian poisoning), Advance-Fee Fraud (419), NHS Medicare credential harvesting, and UK TV Licensing (Amazon SES).
- **🔗 [Malware Triage Lab](https://github.com/magda-uk/malware-triage-lab/blob/main/README.md) (`iocs.csv`):** Unified case IoCs (`1` hosting IP and `5` C2/delivery domains) ingested directly from static and dynamic malware investigations, including **Lumma Stealer** (`MTR-2026-001`) and the **Optimizely Supply-Chain Skimmer** (`MTR-2026-002`).

## 🔹 End-to-End SecOps Pipeline
```mermaid
%%{init: {'theme': 'dark', 'themeVariables': { 'primaryColor': '#111827', 'primaryTextColor': '#F9FAFB', 'primaryBorderColor': '#374151', 'lineColor': '#60A5FA'}}}%%
flowchart LR
    subgraph Sources["📥 Investigation Labs (Raw IoCs)"]
        direction TB
        Phish["📧 phishing-incident-response-lab<br/>alerts.txt (Origin IPs)"]
        Mal["🦠 malware-triage-lab<br/>iocs.csv (C2 IPs & Domains)"]
    end

    subgraph Engine["⚙️ Enrichment Hub"]
        Script["🐍 threat_intel.py<br/>refang() + REST APIs"]
        APIs["🌐 AbuseIPDB · ip-api · VirusTotal v3"]
        Script <--> APIs
    end

    subgraph Output["📊 Triage & Visualisation"]
        direction TB
        IPCSV["📄 triage_report.csv<br/>(IPs tagged by Source_Lab)"]
        DomCSV["📄 domains_report.csv<br/>(Malware C2 Domains)"]
        PBI["🗺️ Power BI Dashboard<br/>Geo Map + Detection Metrics"]
    end

    Phish --> Script
    Mal --> Script
    Script --> IPCSV
    Script --> DomCSV
    IPCSV --> PBI
    DomCSV --> PBI

    style Phish fill:#4A0028,stroke:#E11D48,color:#F9FAFB
    style Mal fill:#4A0028,stroke:#E11D48,color:#F9FAFB
    style Script fill:#0052CC,stroke:#60A5FA,color:#F9FAFB
    style APIs fill:#111827,stroke:#0284C7,color:#F9FAFB
    style IPCSV fill:#111827,stroke:#374151,color:#F9FAFB
    style DomCSV fill:#111827,stroke:#374151,color:#F9FAFB
    style PBI fill:#1A0066,stroke:#8B5CF6,color:#F9FAFB
```
## 🔹 Threat Intelligence Findings: Phishing Evasion vs. Malware Infrastructure
Cross-correlating **AbuseIPDB**, **ASN lookups**, and **VirusTotal** across **19 IPs** (`18` Phishing + `1` Malware) and **5 Malware domains** revealed a sharp operational contrast between disposable phishing nodes and persistent C2 infrastructure:

### **Phishing Origin IPs: The Cloud Evasion Paradox (`18` IPs):** 

All 18 phishing IPs scored `0%` on AbuseIPDB and `0` malicious detections on VirusTotal, with **5 IPs logging a combined `7` suspicious detections** (`141.94.247.208`, `156.70.89.50`, `45.148.103.43`, `178.104.185.22`, and `45.82.13.142`). 

Threat actors relied heavily on cloud/VPS providers, led by **Hetzner Online GmbH** (`AS24940`, 8 IPs), **OVH SAS** (`AS16276`, 3 IPs), **Global Connectivity Solutions LLP** (`AS215540`, 2 IPs across `CA` and `NL`), **Oracle Corporation** (`AS31898`), and **System In Place** (`AS398493`) alongside legitimate sending/CDN infrastructure (**Cloudflare** `AS13335`, **Bird.com** `AS23528`, and **Google LLC** `AS15169`, where `209.85.220.41` logged `186` AbuseIPDB reports and `-36` VT reputation while remaining at `0%` confidence).

### **Malware C2 & Exploit Infrastructure (`1` IP, `4` Malicious Domains):** 
 
 Unlike ephemeral phishing senders, persistent malware infrastructure triggered high-confidence detections:
   - **Hosting IP (`136.113.106.136`, `MTR-2026-002` GCP `AS396982`, US):** Flagged at **`12%`** AbuseIPDB (`3` reports) and **`14/1`** (Malicious/Suspicious) on VirusTotal (`-4` reputation).
   - **C2 & Exploit Kit Domains:** `modedapk[.]net` (*Lumma Stealer*, `Epik LLC`) logged **`19/1`**; `1688360[.]cc` (*Optimizely Skimmer*) logged **`22/0`** (`-65` reputation); and both iOS exploit kit hosts (`5vobauua3ojpklx[.]icu` and `eil786npto9u5bq[.]icu`, registered via `GLOBAL ASSET DOMAINS INC`) logged **`25/1`** and **`26/1`** respectively.

### **Living off Trusted Sites (LOTS) Evasion:** 
The Lumma Stealer delivery host `download1077[.]mediafire[.]com` returned **`0/0`** (`0` reputation) on VirusTotal despite serving a trojanised archive -demonstrating why legitimate file-hosting domains cannot be triaged by domain reputation alone and require payload/hash and endpoint telemetry.

### **Conclusion:** 
Static IP reputation alone fails against disposable phishing VPS nodes and LOTS delivery hosts. Effective SOC triage requires pairing automated IP/domain enrichment and ASN/registrar correlation with header/MIME inspection, behavioural sandbox analysis, and endpoint detection.

## 🔹 SOC Visualisation & Triage Reporting
`threat_intel.py` exports two structured datasets for downstream Power BI reporting without mixing geographic IP data and non-geographic domain records:
- **`triage_report.csv`:** Enriched IP records (`IP_Address`, `Source_Lab`, `Campaign`, `Abuse_Score`, `Total_Reports`, `Country`, `ASN`, `ISP`, `Usage_Type`, `Domain`, and VirusTotal metrics) tagged by source (`Phishing` vs. `Malware`).
- **`domains_report.csv`:** Enriched Malware C2 and delivery domains (`Domain`, `Case_ID`, `Role`, VirusTotal stats, and `Registrar`).

![Geographic Threat Map](images/mapa-amenazas.png)
*(Geographic distribution of 19 enriched origin and C2 IPs across Germany, the United States, France, Canada, the Netherlands, Finland, and UAE).*

## 🔹 Future Enhancements
- **URL & File Hash Enrichment:** Extend VirusTotal lookups beyond IPs and malware domains to inspect phishing URLs, redirect chains, and HTML/attachment SHA-256 hashes.
- **Automated Alerting & SIEM/SOAR Forwarding:** Filter high-signal correlations (e.g., non-zero VT detections or repeated ASNs) and push structured alerts into a SIEM or ticketing workflow.

## 🔹 Connect with me

> **Author:** Magda Dominguez  
> **Focus:** Blue Team Operations | SOC Investigations | Logistics-to-SOC Analytical Mindset  
> 
> [![LinkedIn](https://img.shields.io/badge/Connect-LinkedIn-0A66C2?style=flat-square&logo=linkedin&logoColor=white&labelColor=111827)](https://www.linkedin.com/in/magda-d-infosec) [![GitHub](https://img.shields.io/badge/Portfolio-GitHub-1A1B27?style=flat-square&logo=github&logoColor=white&labelColor=111827)](https://github.com/magda-uk)
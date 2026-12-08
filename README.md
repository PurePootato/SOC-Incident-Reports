# 🛡️ SOC-Incident-Reports
[![Focus](https://img.shields.io/badge/Focus-SOC%20%7C%20SIEM%20%7C%20EDR-critical)](#)
[![Tools](https://img.shields.io/badge/Tools-QRadar%20%7C%20Splunk%20%7C%20CrowdStrike-blueviolet)](#)
[![Framework](https://img.shields.io/badge/Framework-MITRE%20ATT%26CK-informational)](#)
[![Certification](https://img.shields.io/badge/Certification-Security%2B-success)](#)
[![Language](https://img.shields.io/badge/Language-English/Russian-darkblue)](#)


Collection of SOC investigation reports and cybersecurity incident analyses.  
Each report is sanitized for public sharing and demonstrates hands-on triage, analysis, and containment recommendations.  
Tools used: **QRadar, Splunk, Suricata, VirusTotal, MITRE ATT&CK**.

---

## 🔍 About
This repository contains real-style SOC investigation examples based on simulated or lab incidents.  
Each case demonstrates triage, analysis, and containment recommendations following MITRE ATT&CK mapping.

---

## 🧰 Tools Used
- 🟦 **IBM QRadar** — SIEM alert correlation and offense triage  
- 🟧 **Splunk** — log analysis and search queries  
- 🟥 **Suricata** — IDS/IPS alert detection  
- 🟨 **VirusTotal, Talos, Cencys, GreyNoise, AbuseIPDB** — threat intelligence enrichment  
- 🟩 **MITRE ATT&CK** — technique mapping and classification  
- 🟣 **CrowdStrike Falcon** — EDR / endpoint detection, process & file telemetry
---

## 📁 Incident Examples

### SIEM Cases (QRadar / Splunk / Suricata)
| Incident | &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;Preview&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; | Case | Description | MITRE ATT&CK | Tools |
|:--------:|:-------:|------|-------------|--------------|-------|
| 1 | <a href="ColdFusion-Reconnaissance.pdf"><img src="images/siem-01-coldfusion.svg" width="110" alt="ColdFusion Reconnaissance"></a> | [ColdFusion Reconnaissance](ColdFusion-Reconnaissance.pdf) | Probing `/CFIDE/componentutils/` — ColdFusion reconnaissance (404s observed) | **T1595.002** (Active Scanning) | QRadar, Splunk, Suricata |
| 2 | <a href="Reflected-XSS.pdf"><img src="images/siem-02-reflected-xss.svg" width="110" alt="Reflected XSS (SearchPHP)"></a> | [Reflected XSS (SearchPHP)](Reflected-XSS.pdf) | Automated reflected XSS probes via `searchdata` parameter | **T1059.007** (Script) / **T1595** (Recon) | Splunk, Suricata, VirusTotal |
| 3 | <a href="CGI-Bin-Shell-Execution-Attempt.pdf"><img src="images/siem-03-cgi-bin-shell.svg" width="110" alt="CGI-Bin Shell Execution Attempt"></a> | [CGI-Bin Shell Execution Attempt](CGI-Bin-Shell-Execution-Attempt.pdf) | Attempted path traversal to execute `/bin/sh` via `/cgi-bin/` (double-encoded payloads observed) | **T1190** (Exploit Public-Facing Application), **T1059.004** (Unix Shell) | QRadar, Suricata, Splunk, VirusTotal |
| 4 | <a href="Local-File-Inclusion-(LFI)-Probe.pdf"><img src="images/siem-04-lfi-probe.svg" width="110" alt="LFI Probe — /proc/self/environ Reconnaissance"></a> | [LFI Probe — /proc/self/environ Reconnaissance](Local-File-Inclusion-(LFI)-Probe.pdf) | Automated probe attempting to read `/proc/self/environ` (environment disclosure / LFI reconnaissance). All observed requests returned HTTP 403. | T1595.002 (Active Scanning), T1083 (File and Directory Discovery) | QRadar, Suricata, Splunk |
| 5 | <a href="sql-injection-union-timebased-blind.pdf"><img src="images/siem-05-sqli-union.svg" width="110" alt="SQL Injection Attempt — UNION & Time-Based Blind"></a> | [SQL Injection Attempt — UNION & Time-Based Blind](sql-injection-union-timebased-blind.pdf) | Automated SQLi attempts against `/admin/update-issue-bookdeails.php` using `UNION SELECT` and `SLEEP(5)` (data exfiltration & time-based blind checks). All observed requests returned HTTP 403. | T1190 (Exploit Public-Facing Application), T1595.002 (Active Scanning) | Suricata, Splunk, QRadar |
| 6 | <a href="rce-cgi-mozi-botnet-probe.pdf"><img src="images/siem-06-rce-mozi.svg" width="110" alt="RCE Attempt — CGI Command Injection & Mozi Botnet Download"></a> | [RCE Attempt — CGI Command Injection & Mozi Botnet Download](rce-cgi-mozi-botnet-probe.pdf) | Outbound RCE attempt via `/setup.cgi` using `wget` + `sh` to download/execute `Mozi.m` (botnet payload). Request blocked (HTTP 403). | T1190 (Exploit Public-Facing Application), T1105 (Ingress Tool Transfer), T1059.004 (Unix Shell) | Suricata, Splunk, QRadar |
| 7 | <a href="php-rce-directory-traversal.pdf"><img src="images/siem-07-php-rce.svg" width="110" alt="PHP RCE & Directory Traversal Attempt"></a> | [PHP RCE & Directory Traversal Attempt](php-rce-directory-traversal.pdf) | Dual attack combining PHP config abuse (`allow_url_include=1`, `auto_prepend_file=php://input`) and directory traversal via `/index.php?lang=../../`. Both attempts blocked (HTTP 403). | T1190 (Exploit Public-Facing Application), T1006 (Path Traversal), T1059.004 (Unix Shell) | Suricata, Splunk, QRadar |
| 8 | <a href="Multi-stage-SQLi-XSS-Analysis.pdf"><img src="images/siem-08-multistage.svg" width="110" alt="Multi-stage Campaign: SQLi & XSS"></a> | [Multi-stage Campaign: SQLi & XSS](Multi-stage-SQLi-XSS-Analysis.pdf) | **Advanced Analysis:** Detected WAF bypass via **PCRE limit exhaustion**. Correlation of morning SQLi probes with afternoon XSS exploitation. Identified critical **"Detection Only"** WAF misconfiguration (HTTP 200 response for malicious payloads). | **T1190** (Exploit), **T1059.007** (Script),**T1595** (Active Scanning)  | Suricata, Splunk, QRadar, ModSecurity |
| 9 | <a href="Web_Shell_Deployment_via_PEAR_Injection.pdf"><img src="images/siem-09-webshell-pear.svg" width="110" alt="Web Shell Deployment via PEAR Injection (RedTail Botnet)"></a> | [Web Shell Deployment via PEAR Injection (RedTail Botnet)](Web_Shell_Deployment_via_PEAR_Injection.pdf) | **Critical Compromise:** Chained PHP-CGI injection with PEAR (`pearcmd`) arbitrary file write. Confirmed web shell deployment (`/tmp/index1.php`) and sub-second verification (**HTTP 200 OK**). Attributed to automated RedTail cryptomining botnet. | **T1190** (Exploit), **T1505.003** (Web Shell), **T1105** (Tool Transfer), **T1059.004** (Unix Shell) | QRadar, Splunk, Suricata, Threat Intel |
### EDR Cases (CrowdStrike Falcon)
| Incident | &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;Preview&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; | Case | Description | MITRE ATT&CK |
|:--------:|:-------:|------|-------------|--------------|
| 1 | <a href="CrowdStrike_PowerShell_ProcessInjection.pdf"><img src="images/edr-01-process-injection.svg" width="110" alt="PowerShell Process Injection"></a> | [PowerShell Process Injection](CrowdStrike_PowerShell_ProcessInjection.pdf)| Exploitation via PowerShell ExecutionPolicy Bypass → download Start-Hollow.ps1 → process hollowing; EDR blocked and quarantined.  | T1055 (Process Injection), T1059.001 (PowerShell), T1105 (Ingress Tool Transfer) |
| 2 | <a href="./Double-Extension_Dropper_via_Firefox—PowerShell_Bypass.pdf"><img src="images/edr-02-double-extension.svg" width="110" alt="Double-Extension Dropper via Firefox-PowerShell Bypass"></a> | [Double-Extension Dropper via Firefox-PowerShell Bypass](./Double-Extension_Dropper_via_Firefox—PowerShell_Bypass.pdf) | Masqueraded `.pdf.exe` delivered via Firefox → PowerShell `-ExecutionPolicy Bypass`; EDR blocked and quarantined. | T1036 (Masquerading), T1059.001 (PowerShell), T1105 (Ingress Tool Transfer) |
| 3 | <a href="./PowerShell_ExecutionPolicy_Bypass_on_Server.pdf"><img src="images/edr-03-executionpolicy.svg" width="110" alt="PowerShell ExecutionPolicy Bypass on Server"></a> | [PowerShell ExecutionPolicy Bypass on Server](./PowerShell_ExecutionPolicy_Bypass_on_Server.pdf) | Unsigned PowerShell script executed under Administrator via remote interactive session; blocked and quarantined. | T1059.001 (PowerShell), T1562.001 (Execution Policy Tampering) |
| 4 | <a href="./Targeted_RAT_Intrusion&EDR_Evasion.pdf"><img src="images/edr-04-rat-edr-evasion.svg" width="110" alt="Targeted RAT Intrusion & EDR Evasion"></a> | [Targeted RAT Intrusion & EDR Evasion](./Targeted_RAT_Intrusion&EDR_Evasion.pdf) | Multi-stage RDP intrusion → EDR sensor impairment & debugger evasion → fileless Cobalt Strike beacon via `dllhost.exe` (stdin mode) → SYSTEM persistence; full compromise. | T1622 (Debugger Evasion), T1562.001 (Impair Defenses), T1021.001 (RDP), T1071 (C2), T1543.003 (Persistence) |
| 5 | <a href="Linux_Infra_Compromise_and_Espionage.pdf"><img src="images/edr-05-linux-espionage.svg" width="110" alt="Linux Infra Compromise and Espionage"></a> | [Linux Infra Compromise and Espionage](Linux_Infra_Compromise_and_Espionage.pdf) | WordPress SEO poisoning → `curl` masquerading (Googlebot UA) → C2 communication → unauthorized Suricata source compilation in `/root` for network espionage; Detection Only (full compromise). | T1036 (Masquerading), T1059.004 (Unix Shell), T1071 (C2), T1587.001 (Malware Development), T1083 (File Discovery) |
| 6 | <a href="Domain_Controller_Defense_Evasion&Full_Compromise_Attempt.pdf"><img src="images/edr-06-domain-controller.svg" width="110" alt="Domain Controller: Defense Evasion & Full Compromise Attempt"></a> | [Domain Controller: Defense Evasion & Full Compromise Attempt](Domain_Controller_Defense_Evasion&Full_Compromise_Attempt.pdf) | Multi-stage DC intrusion → Defense evasion via Defender impairment (wevtutil) → Scheduled Task persistence (healthcheck.ps1) → blocked SAM/SYSTEM hive dumping via reg.exe; AD reconnaissance successful. | T1003.002 (OS Credential Dumping), T1053.005 (Scheduled Task), T1562.001 (Impair Defenses), T1069.002 (Discovery) |
| 7 | <a href="SMB-Lateral-Movement&RemCom-RAT-Deployment.pdf"><img src="images/edr-07-smb-remcom.svg" width="110" alt="SMB Lateral Movement & RemCom RAT Deployment"></a> | [SMB Lateral Movement & RemCom RAT Deployment](SMB-Lateral-Movement&RemCom-RAT-Deployment.pdf) | Compromised RDP session → UMPPC hook bypass (PhoneExperienceHost.exe) → Credential Access (Firefox dump) → SMB Lateral Movement (RemCom RAT delivery) → Internal NetBIOS scanning; Blocked. | T1021.002 (SMB Shares), T1136.001 (Local Account), T1562.001 (Impair Defenses), T1046 (Network Scanning), T1555 (Credentials from Web Browsers) |
| 8 | <a href="SOC-AWS-Host-Compromise-Incident.pdf"><img src="images/edr-08-aws-host.svg" width="110" alt="SOC-AWS-Host-Compromise-Incident"></a> | [SOC-AWS-Host-Compromise-Incident](SOC-AWS-Host-Compromise-Incident.pdf) | Valid AWS Console login (temp-admin) → SSH using valid key → sudo escalation → fileless `curl ; bash` → outbound C2 → systemd persistence (silent-shell.service). Full host & cloud compromise. | T1078 (Valid Accounts), T1059.004 (Unix Shell), T1105 (Ingress Tool Transfer), T1543.002 (Systemd Service), T1071 (C2 Communication) |
| 9 | <a href="Targeted-Cryptomining-Intrusion-&-Binary-Masquerading.pdf"><img src="images/edr-09-cryptomining.svg" width="110" alt="Targeted Cryptomining Intrusion & Binary Masquerading"></a> | [Targeted Cryptomining Intrusion & Binary Masquerading](Targeted-Cryptomining-Intrusion-&-Binary-Masquerading.pdf) | Compromised RDP session → ASEP indicator wiping (runonce.exe) → internal mail staging (Thunderbird) → GitHub XMRig delivery → masqueraded RuntimeBroker.exe; EDR blocked and quarantined → delayed host discovery (systeminfo.exe). | T1496 (Resource Hijacking), T1036 (Masquerading), T1021.001 (RDP), T1059.001 (PowerShell), T1082 (System Information Discovery), T1070.004 (File Deletion) |
---

## 👨‍💻 Author
**Alexander Isoev (PurePootato)**  
Security Operations Center Analyst  
[🔗LinkedIn](https://www.linkedin.com/in/alexanderisoev/) | [GitHub](https://github.com/PurePootato)


**Note:** Reports are sanitized for public sharing. Internal links, hostnames, and exact host IPs were redacted.

_Full raw artifacts are private. Contact: alexanderisoevf@gmail.com to request vetted access._

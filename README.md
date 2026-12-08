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

<table>
<tr><th width="86">Incident</th><th width="154">&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;Preview&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;</th><th width="154">Case</th><th width="278">Description</th><th width="148">MITRE ATT&amp;CK</th></tr>
<tr><td align="center">1</td><td align="center"><a href="ColdFusion-Reconnaissance.pdf"><img src="images/siem-01-coldfusion.svg" width="110" alt="ColdFusion Reconnaissance"></a></td><td><a href="ColdFusion-Reconnaissance.pdf">ColdFusion Reconnaissance</a></td><td>Probing <code>/CFIDE/componentutils/</code> — ColdFusion reconnaissance (404s observed)</td><td><b>T1595.002</b> (Active Scanning)</td></tr>
<tr><td align="center">2</td><td align="center"><a href="Reflected-XSS.pdf"><img src="images/siem-02-reflected-xss.svg" width="110" alt="Reflected XSS (SearchPHP)"></a></td><td><a href="Reflected-XSS.pdf">Reflected XSS (SearchPHP)</a></td><td>Automated reflected XSS probes via <code>searchdata</code> parameter</td><td><b>T1059.007</b> (Script) / <b>T1595</b> (Recon)</td></tr>
<tr><td align="center">3</td><td align="center"><a href="CGI-Bin-Shell-Execution-Attempt.pdf"><img src="images/siem-03-cgi-bin-shell.svg" width="110" alt="CGI-Bin Shell Execution Attempt"></a></td><td><a href="CGI-Bin-Shell-Execution-Attempt.pdf">CGI-Bin Shell Execution Attempt</a></td><td>Attempted path traversal to execute <code>/bin/sh</code> via <code>/cgi-bin/</code> (double-encoded payloads observed)</td><td><b>T1190</b> (Exploit Public-Facing Application), <b>T1059.004</b> (Unix Shell)</td></tr>
<tr><td align="center">4</td><td align="center"><a href="Local-File-Inclusion-(LFI)-Probe.pdf"><img src="images/siem-04-lfi-probe.svg" width="110" alt="LFI Probe — /proc/self/environ Reconnaissance"></a></td><td><a href="Local-File-Inclusion-(LFI)-Probe.pdf">LFI Probe — /proc/self/environ Reconnaissance</a></td><td>Automated probe attempting to read <code>/proc/self/environ</code> (environment disclosure / LFI reconnaissance). All observed requests returned HTTP 403.</td><td>T1595.002 (Active Scanning), T1083 (File and Directory Discovery)</td></tr>
<tr><td align="center">5</td><td align="center"><a href="sql-injection-union-timebased-blind.pdf"><img src="images/siem-05-sqli-union.svg" width="110" alt="SQL Injection Attempt — UNION & Time-Based Blind"></a></td><td><a href="sql-injection-union-timebased-blind.pdf">SQL Injection Attempt — UNION & Time-Based Blind</a></td><td>Automated SQLi attempts against <code>/admin/update-issue-bookdeails.php</code> using <code>UNION SELECT</code> and <code>SLEEP(5)</code> (data exfiltration & time-based blind checks). All observed requests returned HTTP 403.</td><td>T1190 (Exploit Public-Facing Application), T1595.002 (Active Scanning)</td></tr>
<tr><td align="center">6</td><td align="center"><a href="rce-cgi-mozi-botnet-probe.pdf"><img src="images/siem-06-rce-mozi.svg" width="110" alt="RCE Attempt — CGI Command Injection & Mozi Botnet Download"></a></td><td><a href="rce-cgi-mozi-botnet-probe.pdf">RCE Attempt — CGI Command Injection & Mozi Botnet Download</a></td><td>Outbound RCE attempt via <code>/setup.cgi</code> using <code>wget</code> + <code>sh</code> to download/execute <code>Mozi.m</code> (botnet payload). Request blocked (HTTP 403).</td><td>T1190 (Exploit Public-Facing Application), T1105 (Ingress Tool Transfer), T1059.004 (Unix Shell)</td></tr>
<tr><td align="center">7</td><td align="center"><a href="php-rce-directory-traversal.pdf"><img src="images/siem-07-php-rce.svg" width="110" alt="PHP RCE & Directory Traversal Attempt"></a></td><td><a href="php-rce-directory-traversal.pdf">PHP RCE & Directory Traversal Attempt</a></td><td>Dual attack combining PHP config abuse (<code>allow_url_include=1</code>, <code>auto_prepend_file=php://input</code>) and directory traversal via <code>/index.php?lang=../../</code>. Both attempts blocked (HTTP 403).</td><td>T1190 (Exploit Public-Facing Application), T1006 (Path Traversal), T1059.004 (Unix Shell)</td></tr>
<tr><td align="center">8</td><td align="center"><a href="Multi-stage-SQLi-XSS-Analysis.pdf"><img src="images/siem-08-multistage.svg" width="110" alt="Multi-stage Campaign: SQLi & XSS"></a></td><td><a href="Multi-stage-SQLi-XSS-Analysis.pdf">Multi-stage Campaign: SQLi & XSS</a></td><td><b>Advanced Analysis:</b> Detected WAF bypass via <b>PCRE limit exhaustion</b>. Correlation of morning SQLi probes with afternoon XSS exploitation. Identified critical <b>"Detection Only"</b> WAF misconfiguration (HTTP 200 response for malicious payloads).</td><td><b>T1190</b> (Exploit), <b>T1059.007</b> (Script),<b>T1595</b> (Active Scanning)</td></tr>
<tr><td align="center">9</td><td align="center"><a href="Web_Shell_Deployment_via_PEAR_Injection.pdf"><img src="images/siem-09-webshell-pear.svg" width="110" alt="Web Shell Deployment via PEAR Injection (RedTail Botnet)"></a></td><td><a href="Web_Shell_Deployment_via_PEAR_Injection.pdf">Web Shell Deployment via PEAR Injection (RedTail Botnet)</a></td><td><b>Critical Compromise:</b> Chained PHP-CGI injection with PEAR (<code>pearcmd</code>) arbitrary file write. Confirmed web shell deployment (<code>/tmp/index1.php</code>) and sub-second verification (<b>HTTP 200 OK</b>). Attributed to automated RedTail cryptomining botnet.</td><td><b>T1190</b> (Exploit), <b>T1505.003</b> (Web Shell), <b>T1105</b> (Tool Transfer), <b>T1059.004</b> (Unix Shell)</td></tr>
</table>

### EDR Cases (CrowdStrike Falcon)

<table>
<tr><th width="86">Incident</th><th width="154">&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;Preview&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;</th><th width="154">Case</th><th width="278">Description</th><th width="148">MITRE ATT&amp;CK</th></tr>
<tr><td align="center">1</td><td align="center"><a href="CrowdStrike_PowerShell_ProcessInjection.pdf"><img src="images/edr-01-process-injection.svg" width="110" alt="PowerShell Process Injection"></a></td><td><a href="CrowdStrike_PowerShell_ProcessInjection.pdf">PowerShell Process Injection</a></td><td>Exploitation via PowerShell ExecutionPolicy Bypass → download Start-Hollow.ps1 → process hollowing; EDR blocked and quarantined.</td><td>T1055 (Process Injection), T1059.001 (PowerShell), T1105 (Ingress Tool Transfer)</td></tr>
<tr><td align="center">2</td><td align="center"><a href="./Double-Extension_Dropper_via_Firefox—PowerShell_Bypass.pdf"><img src="images/edr-02-double-extension.svg" width="110" alt="Double-Extension Dropper via Firefox-PowerShell Bypass"></a></td><td><a href="./Double-Extension_Dropper_via_Firefox—PowerShell_Bypass.pdf">Double-Extension Dropper via Firefox-PowerShell Bypass</a></td><td>Masqueraded <code>.pdf.exe</code> delivered via Firefox → PowerShell <code>-ExecutionPolicy Bypass</code>; EDR blocked and quarantined.</td><td>T1036 (Masquerading), T1059.001 (PowerShell), T1105 (Ingress Tool Transfer)</td></tr>
<tr><td align="center">3</td><td align="center"><a href="./PowerShell_ExecutionPolicy_Bypass_on_Server.pdf"><img src="images/edr-03-executionpolicy.svg" width="110" alt="PowerShell ExecutionPolicy Bypass on Server"></a></td><td><a href="./PowerShell_ExecutionPolicy_Bypass_on_Server.pdf">PowerShell ExecutionPolicy Bypass on Server</a></td><td>Unsigned PowerShell script executed under Administrator via remote interactive session; blocked and quarantined.</td><td>T1059.001 (PowerShell), T1562.001 (Execution Policy Tampering)</td></tr>
<tr><td align="center">4</td><td align="center"><a href="./Targeted_RAT_Intrusion&EDR_Evasion.pdf"><img src="images/edr-04-rat-edr-evasion.svg" width="110" alt="Targeted RAT Intrusion & EDR Evasion"></a></td><td><a href="./Targeted_RAT_Intrusion&EDR_Evasion.pdf">Targeted RAT Intrusion & EDR Evasion</a></td><td>Multi-stage RDP intrusion → EDR sensor impairment & debugger evasion → fileless Cobalt Strike beacon via <code>dllhost.exe</code> (stdin mode) → SYSTEM persistence; full compromise.</td><td>T1622 (Debugger Evasion), T1562.001 (Impair Defenses), T1021.001 (RDP), T1071 (C2), T1543.003 (Persistence)</td></tr>
<tr><td align="center">5</td><td align="center"><a href="Linux_Infra_Compromise_and_Espionage.pdf"><img src="images/edr-05-linux-espionage.svg" width="110" alt="Linux Infra Compromise and Espionage"></a></td><td><a href="Linux_Infra_Compromise_and_Espionage.pdf">Linux Infra Compromise and Espionage</a></td><td>WordPress SEO poisoning → <code>curl</code> masquerading (Googlebot UA) → C2 communication → unauthorized Suricata source compilation in <code>/root</code> for network espionage; Detection Only (full compromise).</td><td>T1036 (Masquerading), T1059.004 (Unix Shell), T1071 (C2), T1587.001 (Malware Development), T1083 (File Discovery)</td></tr>
<tr><td align="center">6</td><td align="center"><a href="Domain_Controller_Defense_Evasion&Full_Compromise_Attempt.pdf"><img src="images/edr-06-domain-controller.svg" width="110" alt="Domain Controller: Defense Evasion & Full Compromise Attempt"></a></td><td><a href="Domain_Controller_Defense_Evasion&Full_Compromise_Attempt.pdf">Domain Controller: Defense Evasion & Full Compromise Attempt</a></td><td>Multi-stage DC intrusion → Defense evasion via Defender impairment (wevtutil) → Scheduled Task persistence (healthcheck.ps1) → blocked SAM/SYSTEM hive dumping via reg.exe; AD reconnaissance successful.</td><td>T1003.002 (OS Credential Dumping), T1053.005 (Scheduled Task), T1562.001 (Impair Defenses), T1069.002 (Discovery)</td></tr>
<tr><td align="center">7</td><td align="center"><a href="SMB-Lateral-Movement&RemCom-RAT-Deployment.pdf"><img src="images/edr-07-smb-remcom.svg" width="110" alt="SMB Lateral Movement & RemCom RAT Deployment"></a></td><td><a href="SMB-Lateral-Movement&RemCom-RAT-Deployment.pdf">SMB Lateral Movement & RemCom RAT Deployment</a></td><td>Compromised RDP session → UMPPC hook bypass (PhoneExperienceHost.exe) → Credential Access (Firefox dump) → SMB Lateral Movement (RemCom RAT delivery) → Internal NetBIOS scanning; Blocked.</td><td>T1021.002 (SMB Shares), T1136.001 (Local Account), T1562.001 (Impair Defenses), T1046 (Network Scanning), T1555 (Credentials from Web Browsers)</td></tr>
<tr><td align="center">8</td><td align="center"><a href="SOC-AWS-Host-Compromise-Incident.pdf"><img src="images/edr-08-aws-host.svg" width="110" alt="SOC-AWS-Host-Compromise-Incident"></a></td><td><a href="SOC-AWS-Host-Compromise-Incident.pdf">SOC-AWS-Host-Compromise-Incident</a></td><td>Valid AWS Console login (temp-admin) → SSH using valid key → sudo escalation → fileless <code>curl ; bash</code> → outbound C2 → systemd persistence (silent-shell.service). Full host & cloud compromise.</td><td>T1078 (Valid Accounts), T1059.004 (Unix Shell), T1105 (Ingress Tool Transfer), T1543.002 (Systemd Service), T1071 (C2 Communication)</td></tr>
<tr><td align="center">9</td><td align="center"><a href="Targeted-Cryptomining-Intrusion-&-Binary-Masquerading.pdf"><img src="images/edr-09-cryptomining.svg" width="110" alt="Targeted Cryptomining Intrusion & Binary Masquerading"></a></td><td><a href="Targeted-Cryptomining-Intrusion-&-Binary-Masquerading.pdf">Targeted Cryptomining Intrusion & Binary Masquerading</a></td><td>Compromised RDP session → ASEP indicator wiping (runonce.exe) → internal mail staging (Thunderbird) → GitHub XMRig delivery → masqueraded RuntimeBroker.exe; EDR blocked and quarantined → delayed host discovery (systeminfo.exe).</td><td>T1496 (Resource Hijacking), T1036 (Masquerading), T1021.001 (RDP), T1059.001 (PowerShell), T1082 (System Information Discovery), T1070.004 (File Deletion)</td></tr>
</table>

---

## 👨‍💻 Author
**Alexander Isoev (PurePootato)**  
Security Operations Center Analyst  
[🔗LinkedIn](https://www.linkedin.com/in/alexanderisoev/) | [GitHub](https://github.com/PurePootato)

**Note:** Reports are sanitized for public sharing. Internal links, hostnames, and exact host IPs were redacted.

_Full raw artifacts are private. Contact: alexanderisoevf@gmail.com to request vetted access._

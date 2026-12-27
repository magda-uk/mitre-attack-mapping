# MITRE ATT&CK Lab Mapping

<p align="left">
  <!-- SIEM, Telemetry & Cloud -->
  <img src="https://img.shields.io/badge/Wazuh_SIEM-00aeef?style=flat-square&logo=wazuh&logoColor=white" alt="Wazuh" />
  <img src="https://img.shields.io/badge/Microsoft_Sentinel-0047AB?style=flat-square&logo=microsoft&logoColor=white" alt="Sentinel" />
  <img src="https://img.shields.io/badge/Entra_ID-4B0082?style=flat-square&logo=microsoftazure&logoColor=white" alt="Entra ID" />
  <img src="https://img.shields.io/badge/Sysmon-FF69B4?style=flat-square&logo=windows&logoColor=white" alt="Sysmon" />
  <img src="https://img.shields.io/badge/Windows_Logs-9370DB?style=flat-square&logo=windows&logoColor=white" alt="Windows Event Logs" />

  <!-- Querying, Scripting & Automation -->
  <img src="https://img.shields.io/badge/KQL-1E90FF?style=flat-square&logo=azuredataexplorer&logoColor=white" alt="KQL" />
  <img src="https://img.shields.io/badge/PowerShell-483D8B?style=flat-square&logo=powershell&logoColor=white" alt="PowerShell" />
  <img src="https://img.shields.io/badge/Python_Automation-00008B?style=flat-square&logo=python&logoColor=white" alt="Python" />
  <img src="https://img.shields.io/badge/Wireshark-1E90FF?style=flat-square&logo=wireshark&logoColor=white" alt="Wireshark" />
  <br>

  <!-- Adversary Emulation & Recon -->
  <img src="https://img.shields.io/badge/Kali_Linux-4B0082?style=flat-square&logo=kali-linux&logoColor=white" alt="Kali Linux" />
  <img src="https://img.shields.io/badge/Nmap-FF1493?style=flat-square&logo=nmap&logoColor=white" alt="Nmap" />
  <img src="https://img.shields.io/badge/Metasploit-8A2BE2?style=flat-square&logo=metasploit&logoColor=white" alt="Metasploit" />
</p>

Welcome to my Defensive Security & SOC Analyst portfolio. This repository documents my hands-on investigations, false-positive triage exercises, controlled adversary emulations, and incident response playbooks mapped directly to the **MITRE ATT&CK® Enterprise framework (v19/v20 15 tactics)**.

The cases documented here draw on **live endpoint telemetry** generated on my own workstation (Sysmon, Windows Event Logs, and Wazuh), **real-world phishing campaigns** captured in my inbox, **controlled lab emulations**, and **public forensic attack datasets** (JPCERT EVTX-ATTACK-SAMPLES). Each write-up explicitly distinguishes between confirmed threat activity, controlled emulation, and benign false-positive triage.

> ⚠️ **Explore the Broader Ecosystem**
>
> This MITRE mapping repository operates as part of a wider Security Operations framework:
> * ➡️ **[SOC Analyst Showcase](https://github.com/magda-uk/soc-analyst-showcase)**: Executive summary of my top-tier threat triage cases, KQL/Sigma detections, and security audits.
> * ➡️ **[SOC Analyst Master Portfolio](https://github.com/magda-uk/soc-analyst-portfolio)**: My central hub for daily Blue Team labs, KQL rule creation, and raw log analysis.
> * ➡️ **[Phishing Incident Response Lab](https://github.com/magda-uk/phishing-incident-response-lab)**: Dedicated laboratory for dissecting real-world malicious emails, extracting artefacts, and deploying Python-based SOC automation.

---

## 🔻 My Triage Methodology
While each write-up adapts to the specific threat or telemetry source analysed, every investigation follows five core stages:

- **Scenario / Alert Objective:** Defining what triggered the investigation and the data origin.
- **MITRE ATT&CK Mapping:** Anchoring observed behaviour (or detection context) to a specific Tactic & Technique ID.
- **Telemetry & Artefacts:** Identifying and validating raw evidence sources (Sysmon, Windows Event Logs, PowerShell Operational, PCAPs).
- **Investigation Steps:** Executing step-by-step correlation, process lineage checks, and false-positive filtering.
- **Conclusion & Remediation:** Delivering an evidence-backed verdict alongside actionable containment or tuning recommendations.

---

## 🔻 Lab Mappings by Tactic

### 🔭 Reconnaissance (TA0043)
- [**Active Network Reconnaissance: Nmap SYN Scan Triage**](./01-MITRE-ATTACK-Investigations/TA0043-Reconnaissance/README.md)
  - **T1595.001: Active Scanning: Scanning IP Blocks** *(Controlled Emulation)*
  - **Focus:** Analysing stealth scan behaviour (`-sS`, `-Pn`) and OS fingerprinting telemetry from a Blue Team perspective.

### 🏗️ Resource Development (TA0042)
- [**Burner Account Infrastructure & Rotation: 419 Scam Campaign**](./01-MITRE-ATTACK-Investigations/TA0042-Resource-Development/README.md)
  - **T1585.002: Establish Accounts: Email Accounts** *(Real-World Campaign Triage)*
  - **Focus:** Analysing threat actor infrastructure rotation, webmail abuse (Gmail), and filter evasion patterns.

### 🚪 Initial Access (TA0001)
- [**Incident Report: Mercadona Brand Impersonation & SEG Evasion**](./01-MITRE-ATTACK-Investigations/TA0001-Initial-Access/Phishing-Mercadona-Evasion/README.md)
  - **T1566.002: Phishing: Spearphishing Link** / **T1027: Obfuscated Files or Information** *(Real-World Phishing)*
  - **Focus:** Campaign evolution, Bayesian Poisoning, Base64 HTML evasion, and automated `.eml` parsing (Python).
- [**Phishing Incident: NHS Cloud Abuse & Base64 Tracking**](./01-MITRE-ATTACK-Investigations/TA0001-Initial-Access/Phishing-NHS-Cloud-Abuse/README.md)
  - **T1566.002: Phishing: Spearphishing Link** *(Real-World Phishing)*
  - **Focus:** `storage.googleapis.com` abuse, email header authentication, and tracking artefacts.
- [**Entra ID False Positives: Typo (50126) vs MFA Latency (50207)**](./01-MITRE-ATTACK-Investigations/TA0001-Initial-Access/False-Positive-Entra-ID/README.md)
  - **T1078.004: Valid Accounts: Cloud Accounts** *(Detection Context / False-Positive Triage)*
  - **Focus:** Identity and Access Management (IAM) sign-in triage, separating user friction noise from real credential attacks.

### ⚡ Execution (TA0002)
- [**Living-off-the-Land Binary Execution (Event 1): OEM Service Control**](./01-MITRE-ATTACK-Investigations/TA0002-Execution/README.md)
  - **T1569.002: System Services: Service Execution** *(Benign Activity / False-Positive Tuning)*
  - **Focus:** Analysing LOLBin usage (`sc.exe`), process lineage, and Sysmon XML tuning for false-positive suppression.

### 🏃 Persistence (TA0003)
- [**SOC Lab: Local Account Creation & Persistence**](./01-MITRE-ATTACK-Investigations/TA0003-Persistence/Wazuh-Local-Account-Creation/README.md)
  - **T1136.001: Create Account: Local Account** *(Controlled Emulation / Detection Validated)*
  - **Focus:** Windows Security Event Logs (`4720`, `4732`), elevated PowerShell execution, and Wazuh SIEM alerting.
- [**False Positive Tuning: Registry Event 13 Noise**](./01-MITRE-ATTACK-Investigations/TA0003-Persistence/False-Positive-Registry-Event-13/README.md)
  - **T1112: Modify Registry** | **Related Context:** `T1543.003` (*Windows Service*) *(Benign Activity / False-Positive Triage)*
  - **Focus:** Triaging benign shell extensions, service `ImagePath` changes, and `AppCompatFlags` updates in Sysmon Event ID 13.

### 📈 Privilege Escalation (TA0004)
- [**Security Event Analysis: Special Privileges Assigned (Event ID 4672)**](./01-MITRE-ATTACK-Investigations/TA0004-Privilege-Escalation/README.md)
  - **T1134: Access Token Manipulation** *(Detection Context Only -Benign Privileged Logons)*
  - **Focus:** Auditing Windows Event ID `4672` (`SeImpersonatePrivilege`, `SeDebugPrivilege`) and KQL correlation patterns with Sysmon Event ID 1.

### 🥷 Stealth (TA0005)
- [**PowerShell ScriptBlock Logging & De-obfuscation (Event 4104)**](./01-MITRE-ATTACK-Investigations/TA0005-Defense-Evasion/PowerShell-Deobfuscation-4104/README.md)
  - **T1059.001: PowerShell** / **T1027: Obfuscated Files or Information** *(Controlled Emulation)*
  - **Focus:** Detecting Base64-encoded commands and recovering decoded script content via PowerShell Operational Event ID `4104`.
- [**Sysmon Event ID 8 (CreateRemoteThread): WerFault.exe Injection**](./01-MITRE-ATTACK-Investigations/TA0005-Defense-Evasion/False-Positive-Process-Injection/README.md)
  - **T1055: Process Injection** *(Detection Context / False-Positive Triage)*
  - **Focus:** Validating benign remote thread creation (`RtlpQueryProcessDebugInformationRemote`) during Windows Error Reporting diagnostics.
- [**False Positive Triage: Alternate Data Streams (Event 15)**](./01-MITRE-ATTACK-Investigations/TA0005-Defense-Evasion/False-Positive-Alternate-Data-Streams/README.md)
  - **T1564.004: Hide Artifacts: NTFS File Attributes** *(Benign Activity / Detection Tuning)*
  - **Focus:** Distinguishing Mark-of-the-Web (`Zone.Identifier`) streams on Chrome downloads from concealed ADS payloads, with KQL/Sysmon tuning notes.
- [**VS Code Timestomping Hands-On Evidence (Event 2)**](./01-MITRE-ATTACK-Investigations/TA0112-Defense-Impairment/False-Positive-Timestomping/README.md)
  - **T1070.006: Indicator Removal: Timestomp** *(Benign Activity / False-Positive Triage)*
  - **Focus:** Investigating timestamp changes on VS Code `.tmp` files to baseline developer-tool noise while preserving forensic timeline visibility.

### 🛡️ Defense Impairment (TA0112)
- *Planned Coverage — Security Log Clearing & Control Tampering (`T1685.005` / `T1685`)*
  - **Status:** Tracked in line with the 2026 MITRE ATT&CK Enterprise split (`TA0005 Stealth` vs `TA0112 Defense Impairment`). No confirmed impairment lab published yet; planned detection lab covers Windows Security Log clearing (`Event ID 1102`) and security-control tampering in Wazuh.

### 🔑 Credential Access (TA0006)
- [**SOC Lab: RDP Authentication Failure & Brute-Force Detection**](./01-MITRE-ATTACK-Investigations/TA0006-Credential-Access/Wazuh-RDP-Brute-Force/README.md)
  - **T1110.001: Brute Force: Password Guessing** *(Controlled Emulation / Detection Validation)*
  - **Focus:** Nmap reconnaissance, NLA-compatible RDP testing (`xfreerdp`), and Event ID `4625` detection in Wazuh.
- [**Forensic Analysis: Mimikatz LSASS Access (Event 10)**](./01-MITRE-ATTACK-Investigations/TA0006-Credential-Access/Mimikatz-LSASS-Access/README.md)
  - **T1003.001: OS Credential Dumping: LSASS Memory** *(Public Attack Dataset JPCERT EVTX / True Positive)*
  - **Focus:** Dissecting Sysmon Event ID 10 `ProcessAccess` telemetry and `GrantedAccess` (`0x1010`  `PROCESS_VM_READ`) targeting `lsass.exe`.

### 🔍 Discovery (TA0007)
- [**Log Analysis: High-Velocity Local Group Enumeration Triage (Event 4798)**](./01-MITRE-ATTACK-Investigations/TA0007-Discovery/README.md)
  - **T1069.001: Permission Groups Discovery: Local Groups** *(Detection Context / False-Positive Triage)*
  - **Focus:** Correlating Windows Security Event ID `4798` bursts with Sysmon Event ID 1, digital signatures, and VirusTotal hashing to confirm benign Malwarebytes (`MBAMService.exe`) activity.

### 🚶🏽‍♀️ Lateral Movement (TA0008)
- [**Security Event Analysis: Endpoint Authentication & Session Telemetry**](./01-MITRE-ATTACK-Investigations/TA0008-Lateral-Movement/README.md)
  - **T1021.002: Remote Services: SMB/Windows Admin Shares** *(Detection Context Only: Baseline Telemetry)*
  - **Focus:** Interpreting Logon Types 2, 3, and 5 (`Event ID 4625 / 4624`) and NTLM sub-status codes (`0xC000006A`, `0xC0000064`) to spot potential SMB probing.

### 📁 Collection (TA0009)
- [**Active Defence & Cyber Deception (Honeytokens)**](./01-MITRE-ATTACK-Investigations/TA0009-Collection/README.md)
  - **T1005: Data from Local System** / **T1083: File and Directory Discovery** | **D3FEND: D3-DO (Decoy Object)** *(Cyber Deception / Controlled Detection Test)*
  - **Focus:** Deploying a Canarytoken decoy (`intranet_admin_portal.txt`) to generate high-fidelity alerts on unauthorised file browsing.

### 📡 Command and Control (TA0011)
- [**SOC Lab: Sysmon Activity Correlation & Telemetry Analysis**](./01-MITRE-ATTACK-Investigations/TA0011-Command-and-Control/Sysmon-Wireshark-Correlation/README.md)
  - **T1059.001: PowerShell** | **T1071.001: Web Protocols** *(Detection Context / Controlled Telemetry Correlation)*
  - **Focus:** Cross-event correlation via `ProcessGuid` (Sysmon 1, 11, 3), Wireshark HTTP stream analysis, and PowerShell runtime artefact baselining.
- [**False Positive Triage: DNS IPv6 Resolution (Event 3)**](./01-MITRE-ATTACK-Investigations/TA0011-Command-and-Control/False-Positive-DNS-IPv6/README.md)
  - **T1071.004: Application Layer Protocol: DNS** *(Detection Context / False-Positive Triage)*
  - **Focus:** Evaluating outbound UDP/53 traffic from VS Code, `/64` IPv6 prefix correlation, and DNS resolver validation criteria.

### 📤 Exfiltration (TA0010)
- [**Threat Hunting: Process Memory Dumping & Exfiltration Detection (ProcDump)**](./01-MITRE-ATTACK-Investigations/TA0010-Exfiltration/README.md)
  - **T1003.001: LSASS Memory** / **T1048: Exfiltration Over Alternative Protocol** *(Controlled Emulation / Detection & SOAR Development)*
  - **Focus:** Multi-stage correlation (Sysmon 1, 11, 3 + `PSReadLine`), KQL hunting logic, and Microsoft Sentinel SOAR (Logic Apps) alert automation.

### 💥 Impact (TA0040)
- [**SOC Lab: Ransomware Behavioural Emulation & File Integrity Monitoring (FIM)**](./01-MITRE-ATTACK-Investigations/TA0040-Impact/README.md)
  - **T1486: Data Encrypted for Impact** *(Safe Behavioural Emulation)* | **T1059.006: Python** | **T1083: File and Directory Discovery**
  - **Focus:** Non-destructive Python emulation (Base64-encoded `.locked` copies + ransom note against synthetic logistics PI/GFR datasets) and Wazuh `syscheck` alert triage.

---

## 🔻 Threat Hunting Playbooks
Beyond reactive SIEM triaging, I develop proactive KQL hunting queries and active defence mechanisms (mapped to MITRE D3FEND):

- [**PowerShell Encoded Command Hunting**](./02-Threat-Hunting-Playbooks/powershell-encoded/README.md)  KQL playbook to hunt Base64 obfuscation.
- [**LSASS Access Hunting**](./02-Threat-Hunting-Playbooks/lsass-access/README.md)  KQL playbook for memory dumping and `.dmp` file creation.
- [**Auth Anomalies Hunting**](./02-Threat-Hunting-Playbooks/authentication-anomalies/README.md) KQL playbook targeting Impossible Travel and MFA fatigue.

---

## 🔻 Application Security & Secure Code Review
While this repository focuses on SOC Operations and Threat Hunting, I also apply my Software & Data Engineering background to Application Security (AppSec) and secure remediation:

- [**Shelfie API: Security Assessment & Remediation Playbook**](https://github.com/magda-uk/shelfie-security-audit) Penetration testing report, STRIDE threat model, and Python/Flask/SQL Low-Level Design (LLD) remediation.

---

## 🔻 Connect with me

**Magda Dominguez**  
Blue Team operations 🔻 SOC investigations 🔻 Logistics-to-SOC analytical mindset

[![Magda Dominguez LinkedIn](https://img.shields.io/badge/LinkedIn-Magda_Dominguez-9370DB?style=flat-square&logo=linkedin&logoColor=white)](https://www.linkedin.com/in/magda-d-infosec)

> I'm actively seeking a Cyber Security / SOC Analyst role where I can bring my structured troubleshooting, log analysis, and secure architecture skills to a dedicated security team.
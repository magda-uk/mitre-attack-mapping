# 🕵️‍♀️ Incident Investigation: LSASS Memory Access via Mimikatz (T1003 - Credential Access)

**Data Source:** [JPCERT EVTX-ATTACK-SAMPLES dataset](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES/blob/master/Credential%20Access/sysmon_10_lsass_mimikatz_sekurlsa_logonpasswords.evtx/)


**MITRE ATT&CK:** [T1003.001 - OS Credential Access: LSASS Memory](https://attack.mitre.org/techniques/T1003/001/)

## 1. Executive Summary
A critical security event was detected involving unauthorized access to the Local Security Authority Subsystem Service (`lsass.exe`) process memory. The telemetry indicates the execution of the well-known credential extraction tool, Mimikatz, directly from a user's desktop, successfully requesting memory read access to LSASS. 
> 📖 **Standard Operating Procedure (SOP):** This end-to-end analysis, covering credential dumping telemetry and data exfiltration, follows the detection workflows defined in my [Threat Hunting Playbook: LSASS Access & Credential Dumping](/02-Threat-Hunting-Playbooks/lsass-access/README.md).

## 2. MITRE ATT&CK Mapping
- **Tactic:** TA0006 - Credential Access
- **Technique:** T1003 - OS Credential Dumping
- **Sub-technique:** T1003.001 - LSASS Memory
- **Data Source / Classification:** Public Attack Dataset (`JPCERT EVTX-ATTACK-SAMPLES`) — True Positive Detection

*Context:* Detecting untrusted processes opening a handle to `lsass.exe` with `GrantedAccess` rights such as `0x1010` (Sysmon Event ID 10) is a high-fidelity method for SOC analysts to identify suspected in-memory credential dumping (`T1003.001`) before lateral movement occurs.

## 3. Triggering Event (The Alert)
The investigation was initiated by a Sysmon Event ID 10 (ProcessAccess) alert. This event is triggered when a process opens a handle to another process, which is heavily monitored when the target is `lsass.exe` due to its role in managing system credentials.

## 4. Log Analysis & Evidence

### Sysmon Event ID 10 (Process Access)
The following telemetry was captured during the triage phase:

![Sysmon Event 10 - Mimikatz Accessing LSASS](./images/lsass-access.png)

**Key Finding Breakdown:**
*   **SourceImage:** `C:\Users\IEUser\Desktop\mimikatz_trunk\Win32\mimikatz.exe`
    *   *Analysis:* The attacker dropped and executed the Mimikatz binary directly from the user's desktop environment.
*   **TargetImage:** `C:\Windows\system32\lsass.exe`
    *   *Analysis:* Confirms the target is the LSASS process, which stores active credentials in memory.
*   **GrantedAccess:** `0x1010`
    *   *Analysis:* This specific hexadecimal code represents `PROCESS_VM_READ` (0x0010) and `PROCESS_QUERY_LIMITED_INFORMATION` (0x1000). This is a massive red flag, as it proves the source process requested and was granted the exact permissions needed to read and dump the memory of LSASS.
*   **CallTrace:** 
    *   *Analysis:* The call stack confirms the execution flow originated from the `mimikatz.exe` binary itself, validating the source of the malicious API call.

## 5. Conclusion
This is a **True Positive** for suspicious LSASS process access consistent with credential dumping activity (`T1003.001`). The telemetry confirms that `mimikatz.exe` requested and was granted `0x1010` (`PROCESS_VM_READ` + `PROCESS_QUERY_LIMITED_INFORMATION`) permissions against `lsass.exe`.

*Forensic Scope Note:* While this event strongly indicates credential dumping intent, the specific Mimikatz module executed and whether credentials were successfully extracted cannot be confirmed from Sysmon Event ID 10 alone without correlating additional host telemetry (e.g., command-line logs, PowerShell Script Block logs, or memory/file artefacts).

In a production environment, immediate response actions would include isolating the affected host (`PC04.example.corp`), resetting credentials for affected user and service accounts, and hunting for subsequent lateral movement originating from this endpoint.

---

### Authored by
**Magda Dominguez**  
Security Operations • Detection Engineering • Blue Team

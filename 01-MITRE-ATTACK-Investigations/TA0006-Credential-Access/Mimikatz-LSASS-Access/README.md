# 🕵️‍♀️ Incident Investigation: LSASS Memory Access via Mimikatz (T1003 - Credential Access)

**Data Source:** [JPCERT EVTX-ATTACK-SAMPLES dataset](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES/blob/master/Credential%20Access/sysmon_10_lsass_mimikatz_sekurlsa_logonpasswords.evtx/)


**MITRE ATT&CK:** [T1003.001 - OS Credential Access: LSASS Memory](https://attack.mitre.org/techniques/T1003/001/)

## 1. Executive Summary
A Sysmon Event ID 10 (`ProcessAccess`) record from the `JPCERT EVTX-ATTACK-SAMPLES` dataset was analysed to investigate suspicious access to the Local Security Authority Subsystem Service (LSASS).

The telemetry identifies a process named `mimikatz.exe` accessing lsass.exe with GrantedAccess 0x1010, which includes memory-reading permissions.

This behaviour is consistent with a potential credential-dumping attempt associated with MITRE ATT&CK T1003.001 (LSASS Memory).

However, the available ProcessAccess telemetry does not independently confirm that credentials were successfully extracted.

>**Investigation Classification**: Suspicious LSASS memory access observed in a public attack dataset.

> 📖 **Standard Operating Procedure (SOP):** This end-to-end analysis, covering credential dumping telemetry and data exfiltration, follows the detection workflows defined in my [Threat Hunting Playbook: LSASS Access & Credential Dumping](/02-Threat-Hunting-Playbooks/lsass-access/README.md).

## 2. MITRE ATT&CK Mapping
- **Tactic:** TA0006 - Credential Access
- **Technique:** T1003 - OS Credential Dumping
- **Sub-technique:** T1003.001 - LSASS Memory
- **Data Source / Classification:** Public Attack Dataset (`JPCERT EVTX-ATTACK-SAMPLES`) — True Positive Detection

- **Context**: Credential Access / Suspicious ProcessAccess Telemetry.
This investigation examines Sysmon Event ID 10 telemetry associated with a process named mimikatz.exe accessing lsass.exe.
The recorded access mask (`0x1010`) includes permissions relevant to reading process memory, making the event consistent with potential LSASS credential-dumping activity.
The behaviour is mapped to MITRE ATT&CK T1003.001 (OS Credential Dumping: LSASS Memory).
However, the ProcessAccess event alone does not demonstrate successful credential extraction, credential compromise, or subsequent lateral movement.
- >*Mapping Classification: Suspicious activity consistent with T1003.001, supported by process-access telemetry.*


## 3. Triggering Event (The Alert)
The investigation was initiated by a Sysmon Event ID 10 (ProcessAccess) alert. This event is triggered when a process opens a handle to another process, which is heavily monitored when the target is `lsass.exe` due to its role in managing system credentials.

## 4. Log Analysis & Evidence

### Sysmon Event ID 10 (Process Access)
The following telemetry was captured during the triage phase:

![Sysmon Event 10 - Mimikatz Accessing LSASS](./images/lsass-access.png)

**Key Finding Breakdown:**
*   **SourceImage:** `C:\Users\IEUser\Desktop\mimikatz_trunk\Win32\mimikatz.exe`
    *   *Analysis:* The SourceImage field identifies a process named mimikatz.exe located within a user's Desktop directory.The executable name and path are consistent with the Mimikatz tool referenced by the public attack dataset. However, this event does not independently establish how the executable was delivered to the endpoint or whether an attacker manually placed it there.
*   **TargetImage:** 
 `C:\Windows\system32\lsass.exe`
    *   *Analysis:* Confirms the target is the LSASS process, which stores active credentials in memory.
*   **GrantedAccess:** `0x1010`
    * *Analysis:* The recorded access mask 0x1010 includes:
`0x0010: PROCESS_VM_READ`
`0x1000: PROCESS_QUERY_LIMITED_INFORMATION`
These permissions are relevant to process-memory inspection and are particularly sensitive when the target is lsass.exe.
The combination of a Mimikatz-associated source process, LSASS as the target, and memory-reading permissions represents a strong indicator of suspicious credential-access activity.
However, the access mask does not independently confirm that LSASS memory was successfully read, dumped, or used to extract credentials.

    - >SOC Assessment: High-priority suspicious process-access event requiring investigation and correlation with additional endpoint telemetry.   
*   **CallTrace:** 
    *   *Analysis:* The CallTrace field provides information about the execution stack associated with the process-access operation.
This information can support investigation of the modules involved in accessing LSASS.
However, the call stack should be interpreted alongside SourceImage, TargetImage, GrantedAccess, and other available telemetry.
The CallTrace alone does not establish malicious intent or confirm successful credential extraction.

## 5. Conclusion


**Verdict: Suspicious LSASS Memory Access / Credential-Dumping Behaviour**

The investigation identified Sysmon Event ID 10 telemetry showing a process named `mimikatz.exe` accessing `lsass.exe` with memory-reading permissions (`GrantedAccess: 0x1010`).

The observed behaviour is consistent with MITRE ATT&CK T1003.001 (OS Credential Dumping: LSASS Memory).

The combination of the source executable, target process, and requested access rights provides strong evidence of suspicious credential-access activity within the public attack dataset.

However, the available telemetry does not independently confirm:

- Successful extraction of credentials.
- Execution of a specific Mimikatz credential-dumping module.
- Subsequent use of compromised credentials.
- Lateral movement originating from the endpoint.

**Final SOC Assessment:** High-confidence suspicious LSASS access consistent with credential-dumping behaviour. Successful credential extraction remains unconfirmed.

### 6. Recommended SOC Response

In a production environment, this activity would warrant:

1. Prioritising the alert for investigation.
2. Correlating Sysmon Event ID 10 with process-creation telemetry and available endpoint security alerts.
3. Reviewing process lineage, executable hashes, and associated command-line activity.
4. Assessing whether credential exposure occurred before determining the appropriate credential-reset scope.
5. Considering endpoint isolation and credential protection measures according to the organisation's incident response procedures.
6. Investigating potential follow-on authentication activity or lateral movement.

---

## 🔻 Connect with me

**Magda Dominguez**  
Blue Team operations 🔻 SOC investigations 🔻 Logistics-to-SOC analytical mindset

[![Magda Dominguez LinkedIn](https://img.shields.io/badge/LinkedIn-Magda_Dominguez-9370DB?style=flat-square&logo=linkedin&logoColor=white)](https://www.linkedin.com/in/magda-d-infosec)

> I'm actively seeking a Cyber Security / SOC Analyst role where I can bring my structured troubleshooting, log analysis, and secure architecture skills to a dedicated security team.

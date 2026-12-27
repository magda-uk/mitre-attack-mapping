# Log Analysis & Correlation
# (False Positive - Reconnaissance)


![Windows Security Logs](https://img.shields.io/badge/Windows%20Security%20Logs-0078D6?style=flat-square&logo=windows&logoColor=white)
![Sysmon](https://img.shields.io/badge/Sysmon%20Telemetry-4B275F?style=flat-square&logo=sysinternals&logoColor=white)
![VirusTotal](https://img.shields.io/badge/VirusTotal-394EFF?style=flat-square&logo=virustotal&logoColor=white)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT&CK%C2%AE-ff66b3?style=flat-square)
![Hashing](https://img.shields.io/badge/Hashing%20(SHA256)-80bfff?style=flat-square)
![False Positive](https://img.shields.io/badge/Verdict-False%20Positive-d8b4ff?style=flat-square)


## 📌 Executive Summary
During routine endpoint monitoring on `Azul_Fifty`, a high-velocity burst of Windows Security Event ID `4798` was detected (10 consecutive local group enumeration events within the same second), a pattern commonly associated with discovery tools such as BloodHound or SharpHound.

Structured triage across Windows Security Logs and Sysmon telemetry confirmed the activity was benign and originated from the endpoint's authorised Anti-Malware service (`MBAMService.exe`) running under `NT AUTHORITY\SYSTEM`. Hash verification and digital signature checks via VirusTotal confirmed **0 detections** across the related Malwarebytes binaries (`DDSHelper.exe` and `Malwarebytes.exe`).

- **Verdict:** False Positive (Benign AV/EDR Activity)
- **Impact:** None
- **Action:** Alert closed; no incident response required.
- **Tuning Recommendation:** Exclude `C:\Program Files\Malwarebytes\Anti-Malware\MBAMService.exe` strictly when running under `NT AUTHORITY\SYSTEM` to reduce alert fatigue.
---

## 🔷 Incident Summary
This investigation documents the triage of a rapid burst of Windows Security Event ID `4798` (*"A user's local group membership was enumerated"*), generating 10 consecutive events in one second.

Forensic correlation across Windows Security Logs and Sysmon Event ID 1 confirmed the enumeration was triggered by the legitimate Malwarebytes Anti-Malware service (`MBAMService.exe`) executing under `SYSTEM`. Both associated binaries were hashed and validated:

- **Auxiliary helper (`DDSHelper.exe`):** Valid Malwarebytes digital signature; **0/68 detections** on VirusTotal.
- **Primary application (`Malwarebytes.exe`):** Valid Malwarebytes digital signature; **0 detections (clean)** on VirusTotal.

No unauthorised account activity, privilege escalation, or adversarial reconnaissance tooling was identified. The burst was closed as a **False Positive** driven by routine background Anti-Malware operations.



---

## 🔷 Alert Context & Initial Hypothesis
During routine log review on the endpoint `Azul_Fifty`, an anomaly was detected: **10 consecutive 4798 events** were generated within the exact same second. 

*   **Initial Threat Hypothesis:** A compromised account or unauthorised script may be actively mapping local administrative groups to plan lateral movement or privilege escalation .

**MITRE ATT&CK**: T1069 – Permission Groups Discovery 


---

## 🔷 Triage & Evidence Analysis

To validate the hypothesis, a detailed inspection of the event properties was conducted following a standard 3-step triage methodology:

### 1. The Caller (Who is asking?)
*   **Security ID:** `SYSTEM`
*   **Account Name:** `AZUL_FIFTY$`
*   **Assessment:** Benign. The enumeration was initiated by the local operating system account, not an interactive or remote user session.

### 2. The Process (What is executing?)
*   **Process Name:** `C:\Program Files\Malwarebytes\Anti-Malware\MBAMService.exe`
*   **Assessment:** Benign. The calling process is the legitimate service executable for Malwarebytes, the endpoint's authorised security solution.

### 3. The Target (What are they looking at?)
*   **Target Users:** `Administrator`, `DefaultAccount`, `Guest`, `magda`
*   **Assessment:** Routine. The logs show a sequential iteration through every local account on the machine. This is consistent with an AV/EDR solution performing a routine background security scan or checking account permissions.

---

## 🔷 Evidence Collection

Below is a representative sample of the telemetry. This specific event shows the enumeration of the local `Administrator` account.

![Event 4798 - Representative Sample](./images/4798.png) 

**Complete Event Burst (Chain of Custody)**  
While all events shared the exact same origin (`MBAMService.exe`), the complete sequence is documented below for forensic integrity, showing the sequential iteration through all local accounts.

<details>
<summary>📂 Click here to expand all 10 Event Logs (Raw Evidence)</summary>


![Event 1](./images/4798.png)
![Event 2](./images/4798-2.png)
![Event 3](./images/4798-3.png)
![Event 4](./images/4798-4.png)
![Event 5](./images/4798-5.png)
![Event 6](./images/4798-6.png)
![Event 7](./images/4798-7.png)
![Event 8](./images/4798-8.png)
![Event 9](./images/4798-9.png)
![Event 10](./images/4798-10.png)

</details>

---

## 🔷 Cross-Correlation: Sysmon Event ID 1 & Temporal Analysis



To validate the legitimacy of the processes involved in the burst of Windows Security Event ID 4798 events and to rule out Masquerading, the investigation pivoted to Sysmon telemetry. Two relevant Sysmon Event ID 1 entries were identified: one for the auxiliary Malwarebytes helper (`DDSHelper.exe`) and one for the primary Malwarebytes application binary (`Malwarebytes.exe`), both spawned under expected parent processes.



### 🔹 Sysmon Evidence: DDSHelper.exe

**Image:** `C:\Program Files\Malwarebytes\Anti-Malware\DDSHelper.exe`  
**Parent Process:** `MBAMService.exe`  
**User:** `NT AUTHORITY\SYSTEM`  
**SHA256:** `d2257e7643128166f46a88da45ab9c38b7c23d0d727551dbd9f780a43f4abd11`  
**Signature:** Valid Malwarebytes digital signature

![Event-id-1 ](./images/event-id-1.png)




### 🔹 VirusTotal Validation: DDSHelper.exe

The SHA256 hash of `DDSHelper.exe` was submitted to VirusTotal, returning **0/68 detections**. 

The file was identified as a signed, legitimate Malwarebytes component with no indicators of compromise.


![VirusTotal DDSHelper](./images/virus-total.png)

---

### 🔹 Sysmon Evidence: Malwarebytes.exe

**Image:** `C:\Program Files\Malwarebytes\Anti-Malware\Malwarebytes.exe`  
**Parent Process:** `MBAMService.exe`  
**User:** `Azul_Fifty\WsiAccount`  
**SHA256:** `F668F511118090E7AB4CCDD32BF497DBB5FD5572D2BD1E1F94BA340024CAD192`  
**Signature:** Valid Malwarebytes digital signature


![Sysmon Malwarebytes.exe](./images/malware.png)




### 🔹 VirusTotal Validation: Malwarebytes.exe

The SHA256 hash of `Malwarebytes.exe` was extracted from Sysmon Event ID 1 and submitted to VirusTotal.  
 
The file was confirmed to be a signed, legitimate Malwarebytes executable, consistent with authorised Anti‑Malware activity.


![Sysmon Malwarebytes.exe](./images/virus-total-2.png)





---
## 🔷 MITRE ATT&CK Mapping (Detection Context)

| Observed Behaviour | MITRE Technique | Triage Context |
| :--- | :--- | :--- |
| High-velocity enumeration of local group memberships (`Event ID 4798`) | **`T1069.001` Permission Groups Discovery: Local Groups** | Primary detection hypothesis; confirmed benign routine auditing by `MBAMService.exe`. |
| Sequential iteration over local user accounts | **`T1087.001`  Account Discovery: Local Account** | Secondary discovery context; expected during background AV permission checks. |

---
## 🔷 SOC Flow Diagram (ASCII)
```Code

                 ┌────────────────────────────┐
                 │ Alert: Event ID 4798       │
                 │ High-velocity burst        │
                 └─────────────┬──────────────┘
                               │
                               ▼
                 ┌────────────────────────────┐
                 │ Caller: SYSTEM             │
                 │ → Benign                   │
                 └─────────────┬──────────────┘
                               │
                               ▼
                 ┌────────────────────────────┐
                 │ Process: MBAMService.exe   │
                 │ → Legitimate AV/EDR        │
                 └─────────────┬──────────────┘
                               │
                               ▼
                 ┌────────────────────────────┐
                 │ Target: Local Accounts     │
                 │ → Routine enumeration      │
                 └─────────────┬──────────────┘
                               │
                               ▼
                 ┌────────────────────────────┐
                 │ Sysmon Validation          │
                 │ Signed binary              │
                 │ VT: 0 detections (clean)   │
                 └─────────────┬──────────────┘
                               │
                               ▼
                 ┌────────────────────────────┐
                 │ Verdict: FALSE POSITIVE    │
                 │ Detection tuning needed    │
                 └────────────────────────────┘   
```

---

## 🔷 SOC Timeline
```
[Sequence Start] Multiple Event ID 4798 entries detected in rapid succession
[Step 1] Caller identified as SYSTEM → benign
[Step 2] Process confirmed as MBAMService.exe → legitimate Anti‑Malware service
[Step 3] Enumeration of local accounts observed → routine AV behaviour
[Correlation] Sysmon Event ID 1 located → signed binary, VT 0 detections (clean)
[Correlation] DDSHelper.exe spawned → authorised Malwarebytes helper process
[Analysis] Temporal divergence noted between Security Logs and Sysmon → expected AV diagnostic pattern
[Verification] Full chain of 4798 events documented for forensic completeness
[Verdict] FALSE POSITIVE → no incident response required

```

---


## 🔷 Resolution & Recommendations
*   **Verdict:** False Positive (Expected Behavior).
*   **Action Taken:** No incident response required. The alert is closed.
*   **Detection Engineering Note:** To reduce alert fatigue, the SIEM/Detection rule for Event 4798 should be tuned to exclude (whitelist) the `MBAMService.exe` process when running strictly under the `SYSTEM` account.

---

## 🔷 Author 

**Magda Dominguez**  
*SOC Analyst (L1-ready) Bristol, UK*  
Focused on Blue Team operations, detection engineering and log analysis.

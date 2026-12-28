# Sysmon Event ID 13 (Registry Value Set)
### **Combined Multi‑Event Analysis: Shell Extensions, Service Modification & AppCompatFlags**

**Summary**

Four Sysmon Event ID 13 events were observed during practical Sysmon logging exercises. Although all four originate from legitimate software (NordVPN, McAfee, Windows Photos), they demonstrate three distinct categories of registry modification:

* Shell extensions (NordVPN)
* Service configuration changes (McAfee)
* AppCompatFlags compatibility metadata (`svchost.exe`)

These artefacts are extremely valuable for SOC analysis because they closely resemble attacker techniques such as persistence, service hijacking, execution via shell extensions, and registry‑based evasion. This combined evidence shows how benign activity can mimic malicious behaviour.

---

### Event 1: **NordVPN Shell Command Extension (Directory Context Menu)**

**Log Artefact**

| Field | Value |
| :--- | :--- |
| **Event ID** | `13` |
| **Event Type** | `SetValue` |
| **Timestamp** | `2026-08-27 23:05:56.132` |
| **Process** | `C:\Program Files\NordVPN\NordVPN.exe` |
| **Registry Key** | `HKU\...\Directory\shell\NordVPN-file-share\command\(Default)` |
| **New Value** | `"C:\Program Files\NordVPN\NordVPN.exe" -m --send "Incorrect function."` |
| **User** | `Azul_Fifty\magda` |

**Interpretation**

This modification adds a right‑click command to the Windows Explorer directory context menu. Malware frequently abuses identical registry paths to:

* Execute payloads via context menus
* Establish persistence
* Trigger malicious scripts on user interaction

Although legitimate, the pattern is identical to malicious shell extension techniques.

![event1](./images/EVENT1.png)

---

### Event 2 : **NordVPN Meshnet Shell Extension (File Context Menu)**

**Log Artefact**

| Field | Value |
| :--- | :--- |
| **Event ID** | `13` |
| **Event Type** | `SetValue` |
| **Timestamp** | `2026-08-28 03:50:53.226` |
| **Process** | `C:\Program Files\NordVPN\NordVPN.exe` |
| **Registry Key** | `HKU\...\*\shell\NordVPN-file-share\(Default)` |
| **New Value** | `Send with NordVPN Meshnet` |
| **User** | `Azul_Fifty\magda` |

**Interpretation**

This entry adds a file‑level context‑menu option. The `*\shell\...` path is commonly abused by malware to:

* Execute payloads when users open or right‑click files
* Hide malicious commands behind legitimate UI elements
* Persist through Explorer interactions

Legitimate activity, but highly relevant for SOC practice due to its similarity to attacker techniques.

![event2](./images/EVENT2.png)
---

### Event 3 : **McAfee Service ImagePath Modification (SYSTEM‑Level Service Change)**

**Log Artefact**

| Field | Value |
| :--- | :--- |
| **Event ID** | `13` |
| **Event Type** | `SetValue` |
| **Timestamp** | `2026-08-28 00:06:34.296` |
| **Process** | `C:\Windows\system32\services.exe` |
| **Registry Key** | `HKLM\System\CurrentControlSet\Services\McAfee Scheduled Task - (mc-sustainability)\ImagePath` |
| **New Value** | `"C:\Program Files\McAfee\wps\1.40.161.1\sustainability\mc-sustainability.exe"` |
| **User** | `NT AUTHORITY\SYSTEM` |
| **RuleName** | `T1031, T1050` |

**Interpretation**

This is high-value telemetry. Modifying `ImagePath` under `HKLM\System\CurrentControlSet\Services\...` is closely monitored because adversaries abuse service configurations under **`T1543.003` (Create or Modify System Process: Windows Service)** *(formerly tracked under legacy IDs T1031 / T1050 in older Sysmon rule configs)*.

Attackers abuse service registry keys to:
- Replace legitimate service executables
- Establish persistence
- Escalate privileges or execute payloads as `SYSTEM`

Although this event originated from legitimate McAfee software, the registry pattern closely resembles malicious service hijacking and requires baseline validation.

![event3](images/EVENT3.png)
---

### Event 4 : **AppCompatFlags Modification (svchost.exe - SYSTEM)**

**Log Artefact**

| Field | Value |
| :--- | :--- |
| **Event ID** | `13` |
| **Event Type** | `SetValue` |
| **Timestamp** | `2026-08-28 03:32:28.095` |
| **Process** | `C:\Windows\system32\svchost.exe` |
| **Registry Key** | `HKU\...\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store\C:\Program Files\WindowsApps\Microsoft.Windows.Photos_2026.11060.2004.0_x64__8wekyb3d8bbwe\Photos.exe` |
| **New Value** | `Binary Data` |
| **User** | `NT AUTHORITY\SYSTEM` |
| **RuleName** | `InvDB` |

**Interpretation**

This event shows Windows updating compatibility metadata for a UWP application. The `AppCompatFlags` keys are used to:

* Store compatibility decisions
* Apply execution shims
* Record application failures
* Enforce mitigations
* Track problematic binaries

Attackers sometimes manipulate these keys to:

* Bypass mitigations
* Disable warnings
* Force insecure execution modes
* Hide malicious behaviour

This adds a third category of registry modification to the evidence set.

![EVENT4](images/EVENT4.png)

---

### **MITRE ATT&CK Mapping (Detection Context — Benign Activity)**

- **Classification:** Benign Activity / False-Positive Triage
- **T1112 — Modify Registry:** Primary analytical reference covering all four benign registry changes (Explorer shell extensions, service configuration, and `AppCompatFlags`).
- **T1543.003 — Create or Modify System Process: Windows Service *(Related Context — Event 3)*:** Modern ATT&CK mapping for monitoring `ImagePath` modifications under `HKLM\System\CurrentControlSet\Services`.

---
### **Main Takeaways**


**Legitimate software noise:**  
Legitimate applications can generate registry activity that closely resembles attacker techniques used for persistence, privilege escalation, or evasion.

**Multi-event context:**  
Correlating multiple registry events helps build a clearer understanding of how different processes interact with the registry over time, supporting the development of robust detection logic for suspicious registry activity.


---

### **Authored by**
**Magda Dominguez** 
 
Security Operations • Detection Engineering • Blue Team


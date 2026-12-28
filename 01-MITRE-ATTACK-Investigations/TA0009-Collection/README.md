# Security Event Analysis
# Active Defence & Cyber Deception (Honeytokens) 
![MITRE ATT&CK](https://img.shields.io/badge/MITRE_ATT%26CK-TA0009_Collection-ff66b3?style=for-the-badge)

## 🔻 Summary
Traditional Security Operations often rely on reactive detection mechanisms, which can suffer from high false-positive rates and alert fatigue. This case study explores a proactive **Active Defence** approach using cyber deception, specifically the deployment of a *Honeytoken*.

By strategically placing a tracked, fictitious asset (a decoy document) within a network, SOC analysts can generate **ultra-high-fidelity alerts with a near-zero false-positive rate**. Unauthorised interaction with this decoy provides a strong early indicator of suspicious file-system browsing, lateral movement, or insider threat activity.

---


## 🔻Phase 1: Decoy Deployment & Strategy

**Analysis:**

To simulate an attractive target for an adversary or a malicious insider, a Web Bug / URL Canarytoken was generated. 

*   **Asset Naming Convention:** The decoy URL was embedded within a plain text file named `intranet_admin_portal.txt` to exploit attacker curiosity and credential-harvesting techniques. 

*   **Placement Strategy:** In a real-world enterprise environment, such files or deceptive links are strategically placed in internal wikis, accessible but unmonitored SharePoint directories, or dummy user desktops. Legitimate users have no business rationale to interact with this specific link.

---

## 🔻Phase 2: Trigger & High-Fidelity Detection

![Canarytoken Alert](./images/canarytoken.png)


**Analysis:**

Upon visiting the decoy URL contained within the text file during a controlled test, the browser/HTTP client issued a DNS/HTTP request to the Canarytoken server, immediately generating a high-priority alert.

- **Telemetry Captured:** The alert captured immediate triage context, including source IP address, interaction timestamp, and User-Agent details.

- **Incident Response Value:** Because legitimate users have no business reason to interact with this decoy, the alert warrants immediate priority triage. While still requiring brief validation to rule out authorised security testing, automated crawlers/backups, or accidental clicks, a verified trigger enables rapid escalation and containment.
---

## 🔻MITRE ATT&CK & D3FEND Mapping

### Classification:
- Cyber Deception / Controlled Detection Test

### Defensive Coverage (MITRE ATT&CK)
- **TA0009 - Collection**-
 **[T1005](https://attack.mitre.org/techniques/T1005/)** **Data from Local System:** The decoy detects adversaries attempting to collect sensitive data from local endpoints.

- **TA0007 - Discovery** - **[T1083](https://attack.mitre.org/techniques/T1083/)** **File and Directory Discovery**: Detection coverage for manual or scripted browsing of local directories.

### Defensive Countermeasure (MITRE D3FEND)
*   **D3FEND - [D3-DO](https://d3fend.mitre.org/technique/d3f:DecoyObject/) Decoy Object:** The employment of a deceptive digital object to elicit adversary interaction.

---

## 🔻Author
**Magda Dominguez**  
*SOC Analyst (L1-ready) Bristol, UK*  
Focused on Blue Team operations, detection engineering and log analysis. 


---

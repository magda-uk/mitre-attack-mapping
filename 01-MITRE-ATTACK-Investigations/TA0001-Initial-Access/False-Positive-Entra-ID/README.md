# Log Analysis & Event Triage
## Entra ID Interactive Sign-ins

## 🟪 Summary

This analysis explores interactive user sign-in logs within **Microsoft Entra ID (formerly Azure AD)**. Monitoring cloud identity providers is a core SOC responsibility. This document demonstrates the ability to analyze sign-in telemetry to distinguish between routine user errors, Multi-Factor Authentication (MFA) challenges, and successful access across different cloud applications.

## 🟪 Log Analysis & Event Triage

![Entra ID Interactive Sign-ins](./images/entra.png) 

A review of the Entra ID sign-in logs over a 24-hour period for a specific user object revealed a normal, benign pattern of daily administrative activity. However, several non-success statuses were generated, requiring triage:

### Case Study 1: Invalid Credentials (Error 50126)
*   **Timestamp:** 07/09/2026, 00:33:07
*   **Status:** Failure
*   **Sign-in Error Code:** 50126 (Invalid username or password or Invalid on-premise username or password).
*   **Analysis:** A single failure event occurred for the Azure Portal using single-factor authentication. Crucially, less than a minute later (00:33:58), a "Success" event was logged for the same application requiring MFA.
*   **Verdict:** Benign Authentication Failure (False-Positive Triage).
The authentication sequence is consistent with a benign password-entry error. A single failed sign-in (Error 50126), followed by a successful MFA-authenticated sign-in to the same application, supports this assessment.
However, subsequent successful authentication does not independently prove that the initial failure resulted from a typo or conclusively exclude malicious activity.

- >**SOC Assessment**: No repeated authentication failures were identified within the reviewed events. The available evidence does not establish a brute-force or credential-stuffing attempt. The event is therefore assessed as likely benign, with no further escalation indicated by the available telemetry.

### Case Study 2: MFA Challenge (Error 50207)
*   **Timestamp:** 06/09/2026, 02:45:03
*   **Status:** Interrupted
*   **Sign-in Error Code:** 50207 (User account is required to setup MFA).
*   **Analysis:** The authentication process was paused because Conditional Access policies demanded MFA, but the user had only provided a single factor at that exact second. Two seconds later (02:45:05), the process completed successfully once the MFA token was supplied.
*   **Verdict:** Expected MFA Authentication Flow (Benign Activity)
The interrupted sign-in (Error 50207), followed by a successful authentication two seconds later, is consistent with an expected MFA-related authentication sequence.
The available telemetry supports the conclusion that the authentication process was completed successfully after the initial interruption.
However, the interruption alone does not demonstrate an unauthorised access attempt or malicious authentication activity.

- >**SOC Assessment**: The observed sequence is consistent with legitimate authentication behaviour. No evidence of malicious activity was established from the reviewed events.

## 🟪 MITRE ATT&CK Mapping
* **Tactics:** TA0001 - Initial Access & TA0006 - Credential Access
* **Technique:** T1078.004 - Valid Accounts: Cloud Accounts
* **Technique:** T1110 - Brute Force (False Positive Triage)

**Context:** Detection Context / False-Positive Triage

This investigation examines cloud authentication telemetry relevant to the detection of potential account compromise (T1078.004) and password-guessing activity (T1110).

The observed events do not establish the execution of either ATT&CK technique.

Case Study 1 demonstrates how a failed authentication followed by successful access can be assessed without automatically classifying the activity as brute force.

Case Study 2 examines an MFA-related authentication interruption followed by successful sign-in. This sequence is consistent with legitimate authentication behaviour and does not independently indicate an unauthorised access attempt.

Mapping Classification: Detection context only. No confirmed adversary technique observed.

## 🟪 Cloud Applications & Threat Hunting Context

The logs reveal access to administrative cloud tools from an IPv6 address located in London, GB:
*   **Azure Portal:** Standard management interface.
*   **Kusto Web Explorer:** Used for querying Azure Data Explorer and Sentinel logs via KQL (Kusto Query Language). 

**SOC Recommendations:**

### 1.  **Contextual Alerting:** 
Authentication failure alerts should consider repeated failures, source IP addresses, affected accounts, geographic context, and subsequent successful authentication.

Detection thresholds should be calibrated against the organisation's normal authentication baseline rather than applying a universal fixed threshold.

Correlation: Where available, correlate failed and successful sign-ins using account identifiers, application details, IP addresses, timestamps, authentication requirements, and Conditional Access results.

False-Positive Reduction: Avoid classifying isolated authentication failures as brute-force attacks without supporting evidence of repeated or suspicious activity.

### 2.  **Monitor Kusto Access:** 
Access to tools like Kusto Web Explorer should be strictly monitored, as compromised credentials could allow an attacker to query internal security telemetry and map the environment.

## 🪪 Author

**Magda Dominguez**
*SOC Analyst (L1-ready) | Bristol, UK*
Focused on Blue Team operations, detection engineering and log analysis.
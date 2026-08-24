# Windows SOC Investigation Report

## 1. Executive Summary

A simulated Windows security event dataset was analyzed using a Python-based SOC detection pipeline. The investigation identified multiple security alerts involving authentication activity, PowerShell execution, account creation, and privileged activity.

**Overall Severity:** CRITICAL

**Total Events Analyzed:** 15

**Total Alerts:** 5

**Highest Risk Finding:** Possible Account Compromise with a risk score of 100/100.

## 2. Investigation Scope

The investigation analyzed synthetic Windows Security Event Log data created specifically for SOC detection-engineering practice.

The following event categories were analyzed:

- Authentication events
- Process creation events
- Account creation events
- Privileged activity

## 3. Alert Summary

| Alert | Severity | Risk Score | Priority | User | Source IP |
|---|---|---:|---|---|---|
| Possible Account Compromise | HIGH | 100 | CRITICAL | admin | 10.10.10.50 |
| Suspicious PowerShell Execution | MEDIUM | 55 | MEDIUM | admin | 10.10.10.50 |
| Suspicious PowerShell Execution | MEDIUM | 55 | MEDIUM | admin | 10.10.10.50 |
| Special Privileges Assigned | HIGH | 85 | CRITICAL | admin | 10.10.10.50 |
| New User Account Created | HIGH | 80 | CRITICAL | admin | 10.10.10.50 |

## 4. Detailed Findings

### Finding 1: Possible Account Compromise

- **Severity:** HIGH
- **Risk Score:** 100/100
- **Priority:** CRITICAL
- **Username:** admin
- **Source IP:** 10.10.10.50
- **Indicators:** Failed attempts: 5; Successful login after failures: Yes
- **Description:** 5 failed login attempts from 10.10.10.50 against account admin, followed by a successful login.

### Finding 2: Suspicious PowerShell Execution

- **Severity:** MEDIUM
- **Risk Score:** 55/100
- **Priority:** MEDIUM
- **Username:** admin
- **Source IP:** 10.10.10.50
- **Indicators:** Execution Policy Bypass
- **Description:** PowerShell execution contains suspicious command-line characteristics.

### Finding 3: Suspicious PowerShell Execution

- **Severity:** MEDIUM
- **Risk Score:** 55/100
- **Priority:** MEDIUM
- **Username:** admin
- **Source IP:** 10.10.10.50
- **Indicators:** Encoded PowerShell command
- **Description:** PowerShell execution contains suspicious command-line characteristics.

### Finding 4: Special Privileges Assigned

- **Severity:** HIGH
- **Risk Score:** 85/100
- **Priority:** CRITICAL
- **Username:** admin
- **Source IP:** 10.10.10.50
- **Indicators:** Windows Event ID 4672
- **Description:** Special privileges were assigned to a logon session.

### Finding 5: New User Account Created

- **Severity:** HIGH
- **Risk Score:** 80/100
- **Priority:** CRITICAL
- **Username:** admin
- **Source IP:** 10.10.10.50
- **Indicators:** Windows Event ID 4720
- **Description:** A new Windows user account was created.

## 5. MITRE ATT&CK Mapping

| Alert | Technique ID | Technique | Tactic |
|---|---|---|---|
| Possible Account Compromise | T1110 | Brute Force | Credential Access |
| Suspicious PowerShell Execution | T1059.001 | PowerShell | Execution |
| Suspicious PowerShell Execution | T1059.001 | PowerShell | Execution |
| Special Privileges Assigned | T1078 | Valid Accounts | Defense Evasion / Persistence / Privilege |
| New User Account Created | T1136 | Create Account | Persistence |

## 6. Incident Timeline

| Timestamp | Event ID | Event | User | Source IP | Description |
|---|---:|---|---|---|---|
| 2026-08-24 09:01:12 | 4624 | Successful Logon | ashutosh | 192.168.1.25 | Successful interactive logon |
| 2026-08-24 09:12:44 | 4625 | Failed Logon | admin | 10.10.10.50 | Failed network logon attempt |
| 2026-08-24 09:12:47 | 4625 | Failed Logon | admin | 10.10.10.50 | Failed network logon attempt |
| 2026-08-24 09:12:50 | 4625 | Failed Logon | admin | 10.10.10.50 | Failed network logon attempt |
| 2026-08-24 09:12:53 | 4625 | Failed Logon | admin | 10.10.10.50 | Failed network logon attempt |
| 2026-08-24 09:12:56 | 4625 | Failed Logon | admin | 10.10.10.50 | Failed network logon attempt |
| 2026-08-24 09:13:08 | 4624 | Successful Logon | admin | 10.10.10.50 | Successful network logon after multiple failures |
| 2026-08-24 09:20:15 | 4672 | Special Privileges Assigned | admin | 10.10.10.50 | Special privileges assigned to new logon |
| 2026-08-24 09:24:31 | 4688 | Process Creation | admin | 10.10.10.50 | PowerShell process created |
| 2026-08-24 09:25:02 | 4688 | Process Creation | admin | 10.10.10.50 | Encoded PowerShell command detected |
| 2026-08-24 09:27:14 | 4720 | User Account Created | admin | 10.10.10.50 | New local user account created |
| 2026-08-24 09:29:45 | 4624 | Successful Logon | ashutosh | 192.168.1.25 | Successful interactive logon |
| 2026-08-24 09:35:10 | 4688 | Process Creation | ashutosh | 192.168.1.25 | Normal process creation |
| 2026-08-24 09:42:18 | 4625 | Failed Logon | testuser | 10.10.10.75 | Failed network logon attempt |
| 2026-08-24 09:42:21 | 4625 | Failed Logon | testuser | 10.10.10.75 | Failed network logon attempt |

## 7. Analyst Assessment

The observed activity represents a simulated multi-stage security scenario. Repeated failed authentication attempts were followed by a successful login from the same source address. Subsequent activity included privileged activity, PowerShell execution with suspicious command-line characteristics, and creation of a new account.

The correlation of these events increases the overall risk compared with evaluating each event independently.

## 8. Recommended Response Actions

1. Validate whether the authentication activity was authorized.

2. Investigate the source IP associated with the authentication alerts.

3. Review the affected account for unauthorized changes or credential compromise.

4. Investigate the suspicious PowerShell commands and determine whether they were authorized.

5. Review the newly created account and disable it if unauthorized.

6. Review privileged activity associated with the affected account.

7. Preserve relevant logs and evidence for additional investigation.

## 9. Conclusion

The detection pipeline successfully parsed Windows security events, identified suspicious activity, assigned risk scores, prioritized alerts, mapped detections to MITRE ATT&CK techniques, and produced an automated investigation report.

---

*This report was generated from synthetic Windows security event data for educational and SOC detection-engineering purposes.*
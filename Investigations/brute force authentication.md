# Case 01: Brute Force Authentication Investigation

## 1. Case Overview

This investigation focuses on identifying and analyzing repeated failed Windows authentication attempts that may indicate brute-force activity.

The investigation uses Windows Security Event Logs and Splunk Enterprise to examine authentication failures, identify affected accounts, review source addresses, and determine whether suspicious activity was followed by a successful logon.

**Case ID:** CASE-001  
**Incident Reference:** IR-001  
**Incident Category:** Authentication Attack  
**Investigation Type:** Brute Force Analysis  
**Severity:** Medium (initial assessment; subject to findings)  
**SIEM Platform:** Splunk Enterprise  
**Log Source:** Windows Security Event Logs  
**MITRE ATT&CK:** T1110 – Brute Force  
**Related Technique:** T1110.001 – Password Guessing

## 2. Investigation Objectives

- Identify repeated failed authentication attempts.
- Determine which Windows account was targeted.
- Identify the source IP address where available.
- Examine the frequency and distribution of failed logons.
- Check for successful authentication following failures.
- Identify potential account lockouts.
- Assess whether the activity is legitimate or suspicious.
- Document evidence and recommend appropriate response actions.

## 3. Alert Description

**Alert Name:** Potential Brute Force Authentication Activity

**Alert Condition:** Multiple failed Windows authentication attempts within a short period.

**Primary Event ID:** 4625

**Supporting Event IDs:**

| Event ID | Description | Investigation Relevance |
|---|---|---|
| 4625 | Failed logon | Primary indicator of authentication failures |
| 4624 | Successful logon | Check whether authentication eventually succeeded |
| 4740 | Account locked out | Identify account lockout activity |
| 4648 | Logon attempted using explicit credentials | Additional authentication context |

The presence of multiple failed logons does not independently confirm a brute-force attack.

## 4. Initial Alert Triage

When the alert is received, the analyst should collect the following information:

| Investigation Field | Description |
|---|---|
| Alert timestamp | Time the activity was observed |
| Affected host | Windows endpoint generating the event |
| Target account | Account associated with the failed logon |
| Source IP | Originating address, if recorded |
| Failure count | Number of authentication failures |
| Logon type | Type of Windows logon attempt |
| Account lockout | Whether a lockout event occurred |
| Successful logon | Whether a successful authentication followed |

**Initial triage questions:**

1. Is the affected account expected to receive authentication attempts?
2. Are the failures coming from one source or multiple sources?
3. Are attempts concentrated within a short time window?
4. Did a successful logon occur after repeated failures?
5. Is the activity associated with a known administrative task or service?

## 5. Splunk Investigation Queries

The following searches are starting examples. Validate your index, sourcetype, and extracted field names against your actual Splunk data.

### 5.1 Identify Failed Authentication Attempts

```spl
index=* EventCode=4625
| table _time host TargetUserName IpAddress
        LogonType FailureReason Status SubStatus
| sort - _time
```

**Investigation purpose:**

- Identify failed authentication events.
- Review targeted accounts.
- Examine source addresses.
- Understand authentication failure details.

### 5.2 Identify Repeated Failed Logons

```spl
index=* EventCode=4625
| eval Account=coalesce(TargetUserName, Account_Name, user)
| eval SourceIP=coalesce(IpAddress, src_ip, src)
| fillnull value="Unknown" Account SourceIP
| bin _time span=5m
| stats count as Failed_Attempts by _time host Account SourceIP
| where Failed_Attempts >= 5
| sort - Failed_Attempts
```

**Investigation purpose:**

Identify accounts and sources associated with repeated failures within five-minute buckets.

### 5.3 Examine Successful Logons

```spl
index=* EventCode=4624
| table _time host TargetUserName IpAddress
        LogonType AuthenticationPackageName
| sort - _time
```

**Investigation purpose:**

Determine whether successful authentication occurred during the investigation period.

### 5.4 Investigate Account Lockouts

```spl
index=* EventCode=4740
| table _time host TargetUserName
        SubjectUserName CallerComputerName
| sort - _time
```

**Investigation purpose:**

Identify account lockouts and examine the associated account and caller information.

### 5.5 Correlate Failed and Successful Authentication

```spl
index=* EventCode IN (4624,4625)
| eval Account=coalesce(TargetUserName, Account_Name, user)
| eval SourceIP=coalesce(IpAddress, src_ip, src)
| fillnull value="Unknown" Account SourceIP
| bin _time span=5m
| stats count(eval(EventCode=4625)) as Failed_Attempts
        count(eval(EventCode=4624)) as Successful_Logons
        by _time host Account SourceIP
| where Failed_Attempts >= 5 AND Successful_Logons >= 1
| sort - _time
```

**Investigation purpose:**

Identify five-minute buckets containing both repeated failed authentication and successful logons.

This search identifies a correlation candidate, not proof that the successful authentication resulted from the failed attempts. Review the actual timestamps and event details.

## 6. Detailed Investigation Procedure

### Step 1: Review Authentication Failures

- Search for Windows Event ID 4625.
- Identify the affected endpoint.
- Record the targeted account.
- Examine the source IP address.
- Review failure reasons and logon types.

### Step 2: Analyze Authentication Frequency

- Group failed logons into five-minute intervals.
- Identify repeated attempts.
- Compare activity across accounts and source addresses.
- Determine whether the activity appears isolated or distributed.

### Step 3: Investigate Successful Authentication

- Search for Event ID 4624.
- Examine successful logons involving the affected account.
- Compare timestamps with failed authentication activity.
- Review the source address and logon type.

### Step 4: Review Account Lockouts

- Search for Event ID 4740.
- Identify affected accounts.
- Examine the caller computer name where available.
- Determine whether lockout activity is consistent with the observed failures.

### Step 5: Correlate Supporting Evidence

Review related events, including:

- Windows Security Event ID 4624.
- Windows Security Event ID 4625.
- Windows Security Event ID 4740.
- Windows Security Event ID 4648, where available.

Correlate timestamps, accounts, hosts, and source addresses.

### Step 6: Determine Investigation Outcome

Classify the findings as one of the following:

| Classification | Meaning |
|---|---|
| Benign Activity | Evidence supports legitimate authentication activity |
| Suspicious Activity | Unusual authentication behaviour requires additional investigation |
| Confirmed Security Incident | Supporting evidence establishes unauthorized activity |
| Inconclusive | Available telemetry is insufficient to determine the outcome |

## 7. MITRE ATT&CK Mapping

| Technique ID | Technique | Relevance |
|---|---|---|
| T1110 | Brute Force | Repeated authentication attempts |
| T1110.001 | Password Guessing | Potential repeated password-guessing behaviour |

Reference: https://attack.mitre.org/techniques/T1110/

## 8. Indicators of Compromise and Investigation Clues

Potential indicators include:

- Numerous failed logons involving the same account.
- Repeated authentication failures from one source address.
- Authentication attempts targeting multiple accounts.
- Successful authentication following unusual failure activity.
- Account lockouts associated with unexpected authentication attempts.

These are investigation clues, not independently confirmed indicators of compromise.

## 9. Severity Assessment

| Finding | Suggested Severity |
|---|---|
| Small number of expected authentication failures | Informational |
| Repeated failures from an unfamiliar source | Medium |
| Repeated failures targeting sensitive accounts | High |
| Successful unauthorized authentication with supporting compromise evidence | Critical |

The final severity must consider account sensitivity, endpoint importance, business impact, and supporting evidence.

## 10. Investigation Evidence

Capture genuine evidence from your own Windows and Splunk environment.

| Evidence ID | Description |
|---|---|
| CASE001-01 | Splunk search showing Windows Event ID 4625 |
| CASE001-02 | Repeated authentication failure analysis |
| CASE001-03 | Successful authentication event review |
| CASE001-04 | Account lockout event investigation |
| CASE001-05 | Correlation search and investigation findings |

Recommended evidence location:

`evidence/investigation-timelines/CASE-001-Brute-Force/`

Screenshots must represent actual collected events. If no relevant events are available, document the telemetry limitation rather than inventing investigation results.

## 11. Incident Investigation Report

Complete the following fields after reviewing your actual lab results.

| Field | Investigation Result |
|---|---|
| Case ID | CASE-001 |
| Affected Host | To be populated from evidence |
| Target Account | To be populated from evidence |
| Source IP | To be populated from evidence |
| Failed Authentication Count | To be populated from Splunk |
| Successful Authentication Observed | Yes / No / Inconclusive |
| Account Lockout Observed | Yes / No / Inconclusive |
| MITRE Technique | T1110 |
| Final Severity | To be determined |
| Investigation Status | Pending validation |

### Analyst Findings

**Observed Activity:**  
Document the authentication events identified during the investigation.

**Evidence Analysis:**  
Explain the relationship between failed logons, successful logons, source addresses, and account lockouts.

**Risk Assessment:**  
Describe the potential security impact based on the available evidence.

**Investigation Conclusion:**  
Record whether the activity was benign, suspicious, confirmed, or inconclusive.

**Recommended Actions:**  
Document appropriate next steps based on the findings.

## 12. Recommended Response Actions

If unauthorized brute-force activity is supported by evidence:

1. Notify the appropriate security or IT team.
2. Validate the affected account with its authorized owner.
3. Review successful authentication activity.
4. Follow organizational procedures for account protection.
5. Consider temporary account restrictions only when authorized.
6. Review source-address activity and related endpoint telemetry.
7. Preserve relevant Windows Security logs and Splunk results.
8. Document the incident and escalate according to severity.

Do not automatically block an IP address or disable an account solely because of repeated failed logons.

## 13. Lessons Learned

This investigation reinforces the importance of:

- Continuous authentication monitoring.
- Identifying unusual login patterns.
- Correlating failed and successful authentication.
- Monitoring account lockout activity.
- Understanding Windows Security Event IDs.
- Using Splunk to support evidence-based investigations.
- Applying MITRE ATT&CK to classify observed behaviours.
- Maintaining accurate incident documentation.

## 14. Final Conclusion

The Brute Force Authentication Investigation demonstrates how a SOC analyst can use Windows Security Event Logs and Splunk Enterprise to investigate suspicious authentication behaviour.

By examining repeated failed logons, successful authentication events, account lockouts, and associated account information, the analyst can assess potential brute-force activity and determine appropriate response actions.

This case study provides a structured example of the SOC investigation process, from initial alert triage through evidence correlation, severity assessment, and incident reporting.

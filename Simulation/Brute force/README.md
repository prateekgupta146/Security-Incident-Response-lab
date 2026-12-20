# IR-001: Brute Force Authentication Attempt Simulation

## 1. Incident Overview

### Incident ID
IR-001

### Incident Name
Brute Force Authentication Attempt

### Incident Category
Authentication-Based Security Incident

### Severity
Medium – Initial Assessment

### Primary Monitoring Sources
- Windows Security Event Logs
- Splunk Enterprise
- Windows Event Viewer

### Relevant Windows Event IDs
- 4625 – Failed Logon
- 4624 – Successful Logon
- 4740 – Account Lockout

## 2. Objective

The objective of this simulation is to understand how repeated unsuccessful authentication attempts can indicate a possible brute force attack.

The exercise demonstrates the generation, collection, detection, and investigation of failed Windows authentication events.

The activity will be performed using a designated laboratory test account and will avoid unauthorized access or account disruption.

## 3. Attack Scenario

An account on the monitored Windows endpoint receives multiple unsuccessful authentication attempts.

A SOC analyst identifies the repeated failures and investigates:

- The affected account.
- The source of the authentication attempts.
- The number of failed logons.
- The timestamps of the events.
- Whether a successful authentication followed the failures.
- Whether account lockout occurred.

The observed behaviour is evaluated to determine whether it represents suspicious authentication activity or a legitimate user error.

## 4. MITRE ATT&CK Mapping

| Technique ID | Technique | Description |
|---|---|---|
| T1110 | Brute Force | Repeated authentication attempts |
| T1110.001 | Password Guessing | Repeated attempts using different passwords |

The mapping is used to classify the observed behaviour. It does not establish that an actual adversary performed the activity.

## 5. Lab Requirements

- Windows 11 monitored endpoint.
- Windows Security auditing.
- Splunk Enterprise.
- Configured Windows Security event collection.
- A designated test account.
- Access to Windows Event Viewer.

## 6. Simulation Procedure

### Step 1: Prepare the Test Environment

Before starting:

1. Confirm that the Windows endpoint is operational.
2. Verify that Windows Security events are available.
3. Confirm that the relevant events are searchable in Splunk.
4. Identify a designated laboratory test account.
5. Check the existing account lockout policy.

Do not use a personal or important account for this exercise.

### Step 2: Generate Controlled Failed Authentication Events

Perform a small number of deliberately unsuccessful authentication attempts against the designated test account.

Use only the local authorized Windows laboratory environment.

Important precautions:

- Do not automate password guessing.
- Do not use password-cracking tools.
- Do not test another person's account.
- Avoid repeated attempts that could trigger account lockout.
- Stop immediately if the account becomes locked or the environment behaves unexpectedly.

Record the time at which the controlled test begins.

### Step 3: Verify Windows Security Events

Open:

Windows Event Viewer → Windows Logs → Security

Locate Event ID 4625.

Inspect the following available fields:

- Account Name.
- Logon Type.
- Failure Reason.
- Status.
- Sub Status.
- Source Network Address.
- Event Timestamp.

Record the actual observed information.

### Step 4: Search Failed Logons in Splunk

Use the following SPL query:

```spl
index=* EventCode=4625
| stats count as failed_attempts
        earliest(_time) as first_attempt
        latest(_time) as last_attempt
        by host Account_Name
| sort - failed_attempts
```

Purpose:

- Count failed authentication events.
- Identify the affected host.
- Identify the account involved.
- Determine the observed time range.

Adjust the field names if your Splunk event extraction uses different names.

### Step 5: Examine Individual Events

Use the following query:

```spl
index=* EventCode=4625
| table _time host Account_Name
        Logon_Type Failure_Reason
        Source_Network_Address
| sort - _time
```

Review the actual event records and identify available source information.

### Step 6: Check for Successful Authentication

Search for successful logon events:

```spl
index=* EventCode=4624
| table _time host Account_Name
        Logon_Type Source_Network_Address
| sort - _time
```

Determine whether a successful authentication event occurred during or after the failed attempts.

A successful logon should not automatically be attributed to the same actor without supporting evidence.

## 7. Detection Logic

The detection objective is to identify repeated failed authentication attempts associated with the same host and account.

Example SPL:

```spl
index=* EventCode=4625
| bin _time span=5m
| stats count as failed_attempts
        values(Source_Network_Address) as source_addresses
        by _time host Account_Name
| where failed_attempts >= 5
| sort - failed_attempts
```

The threshold is an illustrative starting point and should be tuned to the actual environment.

The query identifies a pattern requiring investigation. It does not independently prove a brute force attack.

## 8. Investigation Checklist

The analyst should investigate:

1. Which account experienced the failures?
2. How many failures were recorded?
3. What was the first observed attempt?
4. What was the last observed attempt?
5. Was source address information available?
6. Were the failures associated with one source or multiple sources?
7. Was there a subsequent successful authentication?
8. Did the account become locked?
9. Could the activity represent legitimate user error?

## 9. Initial Incident Assessment

The incident should initially be classified as suspicious authentication activity.

Severity must be reassessed using the actual evidence.

Potential escalation factors include:

- Multiple affected accounts.
- Distributed authentication attempts.
- Successful authentication following suspicious failures.
- Attempts involving privileged accounts.
- Evidence of unauthorized access.

## 10. Evidence Collection

Capture and preserve:

- Windows Event ID 4625 records.
- Relevant Event ID 4624 records, if present.
- Splunk search results.
- Event timestamps.
- Account information, appropriately redacted.
- Available source address information.

Evidence should be retained in the corresponding evidence directory.

## 11. Expected Learning Outcomes

This exercise demonstrates:

- Windows authentication event monitoring.
- Failed logon investigation.
- Splunk-based authentication analysis.
- Event aggregation using SPL.
- Identification of suspicious login patterns.
- Basic incident classification.
- Evidence collection and documentation.

## 12. Completion Criteria

The scenario is considered practically completed when:

- Controlled failed authentication events have been generated.
- Event ID 4625 is verified in Windows Event Viewer.
- Corresponding events are searchable in Splunk.
- The detection query has been tested.
- The affected account and event timestamps have been examined.
- Evidence screenshots have been captured.
- Investigation findings have been documented.

## 13. Evidence Checklist

| Evidence ID | Filename | Description |
|---|---|---|
| IR001-01 | failed-logon-event.png | Actual Windows Event ID 4625 |
| IR001-02 | splunk-failed-logons.png | Splunk failed logon search |
| IR001-03 | authentication-analysis.png | Aggregated authentication analysis |
| IR001-04 | authentication-timeline.png | Actual incident timeline or documented event sequence |

## 14. Conclusion

The IR-001 simulation demonstrates how repeated failed authentication events can be identified and investigated using Windows Security Event Logs and Splunk Enterprise.

The exercise provides practical experience in authentication monitoring, event correlation, detection logic development, and initial incident assessment.

The final investigation outcome must be based on the actual events observed during the laboratory exercise.

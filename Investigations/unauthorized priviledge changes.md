# Case 04: Unauthorized Privilege Changes Investigation

## 1. Case Overview

This investigation focuses on identifying potentially unauthorized changes to Windows user accounts and security-group memberships.

Attackers may modify accounts or group memberships to obtain additional permissions, maintain access, or access restricted resources.

The investigation uses Windows Security Event Logs and Splunk Enterprise to examine account creation, account modification, group membership changes, and privileged logon activity.

**Case ID:** CASE-004  
**Incident Reference:** IR-004  
**Incident Category:** Privilege and Account Management  
**Investigation Type:** Privilege Change Analysis  
**Severity:** Medium (initial assessment; subject to findings)  
**SIEM:** Splunk Enterprise  
**Telemetry:** Windows Security Event Logs  
**MITRE ATT&CK:** T1098 – Account Manipulation

## 2. Investigation Objectives

- Identify unexpected account creation.
- Investigate local security-group membership changes.
- Identify modifications to existing accounts.
- Review special privilege assignments.
- Identify the account initiating a change.
- Determine the affected account and security group.
- Assess whether changes were authorized.
- Document investigation findings and response recommendations.

## 3. Alert Description

**Alert Name:** Potential Unauthorized Privilege Modification

**Alert Condition:** Unexpected account-management or security-group membership activity.

Relevant Windows Security Event IDs:

| Event ID | Description |
|---|---|
| 4672 | Special privileges assigned to a new logon |
| 4720 | User account created |
| 4726 | User account deleted |
| 4728 | Member added to global security group |
| 4729 | Member removed from global security group |
| 4732 | Member added to local security group |
| 4733 | Member removed from local security group |
| 4738 | User account changed |

Event ID 4672 indicates special privileges assigned to a logon. It does not independently prove that a privilege change occurred.

## 4. Initial Alert Triage

Collect:

| Field | Investigation Purpose |
|---|---|
| Timestamp | Identify when the change occurred |
| Host | Identify the affected endpoint |
| Event ID | Identify the account-management action |
| Subject Account | Identify the account initiating the action |
| Target Account | Identify the affected account |
| Group Name | Identify the affected security group |
| Member Name | Identify the account added or removed |
| Privilege Information | Review special privileges where available |

Initial questions:

1. Was the account-management activity expected?
2. Which account initiated the change?
3. Which account or group was affected?
4. Was the affected group security-sensitive?
5. Was the activity associated with an approved administrative task?
6. Are other suspicious events associated with the same account?

## 5. Splunk Investigation Queries

Validate actual field names and your Windows event index before using these searches.

### 5.1 Identify New Account Creation

```spl
index=* EventCode=4720
| table _time host SubjectUserName TargetUserName EventCode
| sort - _time
```

### 5.2 Investigate Local Security Group Changes

```spl
index=* EventCode IN (4732,4733)
| table _time host EventCode SubjectUserName
        TargetUserName TargetDomainName MemberName
| sort - _time
```

### 5.3 Investigate Global Security Group Changes

```spl
index=* EventCode IN (4728,4729)
| table _time host EventCode SubjectUserName
        TargetUserName TargetDomainName MemberName
| sort - _time
```

### 5.4 Review Account Modifications

```spl
index=* EventCode=4738
| table _time host SubjectUserName TargetUserName EventCode
| sort - _time
```

### 5.5 Examine Special Privilege Assignments

```spl
index=* EventCode=4672
| table _time host SubjectUserName SubjectDomainName
        PrivilegeList EventCode
| sort - _time
```

### 5.6 Correlate Account Management Events

```spl
index=* EventCode IN (4720,4726,4728,4729,4732,4733,4738)
| stats count as Event_Count
        values(EventCode) as Event_IDs
        values(TargetUserName) as Affected_Accounts
        values(MemberName) as Affected_Members
        by host SubjectUserName
| sort - Event_Count
```

## 6. Detailed Investigation Procedure

### Step 1: Identify the Account-Management Event

- Search the relevant Windows Security Event ID.
- Record the event timestamp.
- Identify the affected endpoint.
- Determine the type of account-management operation.

### Step 2: Identify the Initiating Account

- Examine the Subject account information.
- Identify which account initiated the change.
- Determine whether it belongs to an expected administrator or service account.
- Validate the activity with the authorized account owner where necessary.

### Step 3: Identify the Affected Account

- Examine the Target account fields.
- Identify the member added or removed.
- Review the affected security group.
- Determine whether the change could grant additional permissions.

### Step 4: Correlate Related Events

- Search for account creation events.
- Examine group membership changes.
- Review account modifications.
- Investigate associated privileged logons.
- Compare timestamps and initiating accounts.

### Step 5: Assess Authorization

Determine whether the change was:

- Approved administrative activity.
- An expected lab configuration change.
- An unusual but legitimate account-management operation.
- Potentially unauthorized activity.
- Inconclusive due to insufficient evidence.

### Step 6: Determine Investigation Outcome

Document the evidence and classify the activity as benign, suspicious, confirmed, or inconclusive.

## 7. MITRE ATT&CK Mapping

| Technique | Description |
|---|---|
| T1098 | Account Manipulation |

Reference: https://attack.mitre.org/techniques/T1098/

The mapping provides investigative context and does not mean every account modification represents an attack.

## 8. Potential Indicators

- Unexpected local account creation.
- Unknown accounts added to sensitive groups.
- Unusual group membership changes.
- Unexpected account modifications.
- Administrative changes outside approved maintenance activity.
- Multiple account changes initiated by an unusual account.

## 9. Severity Assessment

| Finding | Suggested Severity |
|---|---|
| Expected account-management activity | Informational |
| Unusual account modification | Medium |
| Unknown account added to a sensitive group | High |
| Confirmed unauthorized privileged access with supporting evidence | Critical |

## 10. Investigation Evidence

| Evidence ID | Description |
|---|---|
| CASE004-01 | Local account enumeration |
| CASE004-02 | Administrators group membership inspection |
| CASE004-03 | Windows Security account-management events |
| CASE004-04 | Splunk group membership change investigation |
| CASE004-05 | Correlated account-management findings |

Recommended location:

`evidence/investigation-timelines/CASE-004-Privilege-Changes/`

If you used observation-only testing and did not generate a controlled membership-change event, document that limitation honestly.

## 11. Incident Investigation Report

| Field | Result |
|---|---|
| Case ID | CASE-004 |
| Affected Host | Populate from evidence |
| Initiating Account | Populate from evidence |
| Affected Account | Populate from evidence |
| Affected Group | Populate from evidence |
| Event ID | Populate from evidence |
| Change Authorized | Yes / No / Inconclusive |
| MITRE Technique | T1098 |
| Final Severity | To be determined |
| Investigation Status | Pending validation |

### Analyst Findings

**Observed Activity:** Describe the account or group-management activity.

**Evidence Analysis:** Explain the initiating account, affected account, group, and related events.

**Risk Assessment:** Describe the possible impact of the change.

**Investigation Conclusion:** Record the final classification.

**Recommended Actions:** Document appropriate response measures.

## 12. Recommended Response Actions

If unauthorized privilege changes are supported by evidence:

1. Preserve relevant Windows Security Events.
2. Validate the activity with the authorized administrator.
3. Identify affected accounts and groups.
4. Follow approved procedures to reverse unauthorized changes.
5. Review related authentication and account-management activity.
6. Assess whether additional accounts were affected.
7. Escalate confirmed incidents.
8. Document containment and recovery actions.

Do not remove users from groups or disable accounts without authorization and impact assessment.

## 13. Lessons Learned

- Account-management events are valuable indicators for SOC investigations.
- Group membership changes must be reviewed in context.
- Subject and Target account fields help identify who performed an action and who was affected.
- Special privilege assignments should not be confused with direct account changes.
- Account activity should be correlated with authentication telemetry.
- Accurate event documentation supports incident response.

## 14. Final Conclusion

This investigation demonstrates how Windows Security Event Logs and Splunk Enterprise can support the identification and investigation of potentially unauthorized account and privilege changes.

By reviewing account creation, group membership changes, account modifications, and privileged logons, SOC analysts can assess potential privilege-related risks and document evidence-based response recommendations.

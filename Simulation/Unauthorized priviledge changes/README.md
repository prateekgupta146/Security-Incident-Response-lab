# IR-004: Unauthorized Privilege Changes

## 1. Incident Overview

This simulation focuses on identifying and investigating unauthorized or suspicious privilege changes within a Windows endpoint environment.

Privilege escalation and unauthorized account modifications can allow an attacker to gain elevated permissions, access restricted resources, modify security configurations, or maintain persistence within a compromised system.

In this controlled lab exercise, Windows Security Event Logs are monitored to identify account creation, account modification, and security-group membership changes.

The investigation uses Splunk Enterprise as the SIEM platform and Windows Security Event Logs as the primary source of evidence.

**Incident ID:** IR-004  
**Incident Category:** Privilege and Account Management  
**Severity:** Medium (initial assessment; subject to investigation)  
**Platform:** Windows 11  
**SIEM:** Splunk Enterprise  
**Telemetry:** Windows Security Event Logs  
**MITRE ATT&CK:** T1098 – Account Manipulation

## 2. Simulation Objectives

- Understand Windows account and privilege-management events.
- Identify suspicious account creation and modification activities.
- Monitor local security-group membership changes.
- Detect unexpected additions to privileged groups.
- Investigate the account responsible for a change.
- Correlate related Windows Security Events in Splunk.
- Document investigation findings and recommend response actions.

## 3. MITRE ATT&CK Mapping

| Technique | Description | Relevance |
|---|---|---|
| T1098 | Account Manipulation | Attackers may modify accounts to obtain or maintain access. |

The simulation focuses on observing account and group-management activity. It does not attempt to perform malicious privilege escalation.

Reference: https://attack.mitre.org/techniques/T1098/

## 4. Relevant Windows Security Event IDs

| Event ID | Description | Investigation Purpose |
|---|---|---|
| 4720 | User account created | Identify unexpected account creation |
| 4726 | User account deleted | Investigate unexpected account removal |
| 4728 | Member added to a global security group | Monitor group membership changes |
| 4729 | Member removed from a global security group | Investigate membership removal |
| 4732 | Member added to a local security group | Detect potentially unauthorized privilege changes |
| 4733 | Member removed from a local security group | Monitor local group membership removal |
| 4738 | User account changed | Identify unexpected account modifications |
| 4672 | Special privileges assigned to a new logon | Review logons associated with sensitive privileges |

**Note:** Event 4672 indicates that special privileges were assigned to a logon; it does not independently prove that an account was added to an administrator group.

Event availability depends on Windows audit policy configuration.

## 5. Controlled Simulation Procedure

### 5.1 Safety Requirements

Perform this exercise only on your own authorized Windows lab machine.

- Do not modify your primary Windows account.
- Do not add an unknown account to the Administrators group.
- Do not change domain or organizational accounts.
- Do not weaken Windows security settings.
- Use a disposable local lab account only if you have administrator authorization.
- If you do not have a suitable test account, use the observation-only alternative below.

### 5.2 Option A: Observation-Only Simulation

This option allows you to inspect account and group information without modifying system privileges.

Open PowerShell and execute:

```powershell
Get-LocalUser | Select-Object Name, Enabled, LastLogon
```

Inspect local group memberships:

```powershell
Get-LocalGroup | Select-Object Name
```

Inspect the local Administrators group:

```powershell
Get-LocalGroupMember -Group "Administrators"
```

These commands provide a baseline of local accounts and privileged group membership.

Capture the output for documentation.

### 5.3 Option B: Controlled Test Account Change

Only perform this option if you have administrator authorization and a disposable local lab account.

1. Open Computer Management.
2. Navigate to Local Users and Groups.
3. Open the Users section.
4. Identify an existing disposable lab test account.
5. Record its current group membership.
6. If appropriate, use a non-privileged test group for a reversible membership-change exercise.
7. Record the change and restore the original membership after the test.
8. Review the generated Windows Security Events.

Do not add the test account to the Administrators group merely to generate an event.

If you cannot safely perform this procedure, Option A is sufficient for the observation component. Document that a controlled membership-change event was not generated.

## 6. Windows Event Log Monitoring

Open Event Viewer:

1. Press `Win + R`.
2. Enter `eventvwr.msc`.
3. Navigate to Windows Logs.
4. Select Security.
5. Use Filter Current Log.
6. Review the relevant event IDs listed in Section 4.

Pay particular attention to:

- Account creation.
- Account modifications.
- Local group membership changes.
- The account responsible for the action.
- The target account affected by the action.
- The affected group name.

For local group membership changes, review Event ID 4732 and Event ID 4733.

## 7. Splunk Detection and Monitoring

The following SPL searches are starting examples. Confirm your actual index, sourcetype, and extracted field names before using them.

### 7.1 Search for Account Creation

```spl
index=* EventCode=4720
| table _time host user TargetUserName SubjectUserName EventCode
| sort - _time
```

### 7.2 Detect Local Security Group Membership Changes

```spl
index=* EventCode IN (4732,4733)
| table _time host EventCode SubjectUserName TargetUserName TargetDomainName
| sort - _time
```

### 7.3 Search for Account Modifications

```spl
index=* EventCode=4738
| table _time host SubjectUserName TargetUserName EventCode
| sort - _time
```

### 7.4 Investigate Special Privilege Assignments

```spl
index=* EventCode=4672
| table _time host SubjectUserName SubjectDomainName EventCode
| sort - _time
```

### 7.5 Review Account Creation and Group Changes Together

```spl
index=* EventCode IN (4720,4728,4729,4732,4733,4738)
| stats count values(EventCode) as Event_IDs
        values(TargetUserName) as Affected_Accounts
        by host SubjectUserName
| sort - count
```

**Important:** Windows event field names may differ depending on the collection method and Splunk field extractions. Validate the fields against your actual events. If a field is unavailable, inspect the raw event before adapting the search.

## 8. Investigation Workflow

When a potentially unauthorized privilege change is identified, follow this workflow:

### Step 1: Identify the Event

- Identify the relevant Windows Event ID.
- Record the timestamp and affected endpoint.
- Determine whether the event represents account creation, modification, or group membership activity.

### Step 2: Identify the Initiating Account

- Examine the Subject account fields.
- Identify the account responsible for initiating the action.
- Determine whether the action was performed by an expected administrator or service account.

### Step 3: Identify the Target Account

- Review the affected account.
- Identify the group involved in the change.
- Determine whether the group provides elevated permissions.

### Step 4: Correlate Related Events

- Review nearby account-management events.
- Search for related successful and failed logons.
- Check for unexpected account creation or additional group changes.
- Review Event ID 4672 where relevant.

### Step 5: Assess the Risk

Consider:

- Was the change authorized?
- Was the initiating account expected to perform the action?
- Was the affected account a known lab account?
- Was the change associated with other suspicious activity?
- Did the change provide access to sensitive resources?

### Step 6: Document Findings

Record the event details, affected account, initiating account, evidence, risk assessment, and recommended response.

## 9. Indicators of Suspicious Activity

Potential indicators include:

- Unexpected creation of a local user account.
- An unknown account added to a sensitive security group.
- Unexpected modifications to an existing account.
- Privilege changes outside approved maintenance windows.
- Account-management activity initiated by an unusual user.
- Multiple account modifications occurring within a short period.

These indicators require investigation and do not automatically establish malicious activity.

## 10. Initial Severity Assessment

| Observation | Suggested Severity |
|---|---|
| Expected administrative account change | Informational |
| Unusual account modification | Medium |
| Unknown account added to a sensitive group | High |
| Multiple suspicious privilege changes with related compromise indicators | Critical |

Final severity should be determined using the incident context, business impact, and supporting evidence.

## 11. Evidence Collection

Capture genuine screenshots from your Windows and Splunk environment.

| Screenshot ID | Evidence Description |
|---|---|
| IR004-01 | PowerShell output showing local user accounts |
| IR004-02 | Local Administrators group membership inspection |
| IR004-03 | Windows Event Viewer showing relevant Security Events |
| IR004-04 | Splunk search results for account or group changes |
| IR004-05 | Splunk investigation showing relevant event fields |

If a controlled membership-change event was not generated, do not present an existing unrelated event as evidence of the simulation. Document the observation-only approach instead.

## 12. Expected Learning Outcomes

After completing this simulation, the analyst should be able to:

- Recognize important Windows account-management events.
- Identify suspicious local group membership changes.
- Understand the significance of privileged logon events.
- Investigate the initiating and affected accounts.
- Correlate account activity using Splunk.
- Assess the risk of unauthorized privilege changes.
- Document investigation evidence and recommended actions.

## 13. Conclusion

The Unauthorized Privilege Changes simulation demonstrates how Windows Security Event Logs and Splunk can support the monitoring and investigation of account-management activities.

By examining account creation, account modification, group membership changes, and special privilege assignments, SOC analysts can identify potentially unauthorized access changes and investigate them before they lead to broader security incidents.

This exercise reinforces the importance of account monitoring, least-privilege principles, event correlation, and evidence-based incident investigation.

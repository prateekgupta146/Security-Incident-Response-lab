# Case 03: Suspicious Process Execution Investigation

## 1. Case Overview

This investigation focuses on identifying and analyzing potentially suspicious process execution on a Windows endpoint.

Process execution is an important source of endpoint telemetry because applications and processes may be used for legitimate administrative operations or abused by attackers to execute unauthorized activities.

The investigation uses Sysmon Event ID 1 and Windows Security Event ID 4688 to examine process creation, command-line information, executable paths, and parent-child relationships.

**Case ID:** CASE-003  
**Incident Reference:** IR-003  
**Incident Category:** Endpoint Process Activity  
**Investigation Type:** Process Execution Analysis  
**Severity:** Medium (initial assessment; subject to findings)  
**SIEM:** Splunk Enterprise  
**Telemetry:** Sysmon and Windows Security Logs  
**MITRE ATT&CK:** T1059 – Command and Scripting Interpreter

## 2. Investigation Objectives

- Identify newly created processes.
- Examine executable paths.
- Investigate parent-child process relationships.
- Review command-line arguments.
- Identify unusual process execution locations.
- Correlate process creation and termination events.
- Assess potentially suspicious execution patterns.
- Document findings and recommended actions.

## 3. Alert Description

**Alert Name:** Potentially Suspicious Process Execution

**Alert Condition:** Process execution from an unusual location or an unexpected process relationship requiring investigation.

Relevant events:

| Event ID | Description |
|---|---|
| Sysmon 1 | Process creation |
| Sysmon 5 | Process termination |
| Sysmon 7 | Image loaded, if enabled |
| Security 4688 | Windows process creation, if auditing enabled |

## 4. Initial Alert Triage

Collect the following:

| Field | Purpose |
|---|---|
| Timestamp | Establish process execution time |
| Host | Identify affected endpoint |
| Process Image | Identify executable |
| Process ID | Identify process instance |
| Parent Image | Identify initiating process |
| Parent Process ID | Support process correlation |
| User | Identify executing account |
| Command Line | Understand execution arguments |
| Executable Path | Review process location |

Initial questions:

1. Is the process expected on the endpoint?
2. Is the executable located in a standard installation directory?
3. Is the parent process legitimate?
4. Does the command line contain unusual arguments?
5. Is the process associated with other suspicious activity?

## 5. Splunk Investigation Queries

Validate your actual index and field names before running these searches.

### 5.1 Review Process Creation

```spl
index=* EventCode=1
| table _time host Image ProcessId ParentImage
        ParentProcessId User CommandLine
| sort - _time
```

### 5.2 Identify Executables in Temporary Locations

```spl
index=* EventCode=1
| eval Process=lower(coalesce(Image, NewProcessName, process_name))
| where match(Process,
    "(\\\\users\\\\[^\\\\]+\\\\(downloads|appdata\\\\local\\\\temp)\\\\)")
| table _time host Process ProcessId ParentImage User
| sort - _time
```

### 5.3 Analyze Parent-Child Process Relationships

```spl
index=* EventCode=1
| stats count as Execution_Count
        values(Image) as Child_Processes
        by host ParentImage
| sort - Execution_Count
```

### 5.4 Review Frequently Executed Processes

```spl
index=* EventCode=1
| eval Process=coalesce(Image, NewProcessName, process_name)
| bin _time span=5m
| stats count as Execution_Count
        values(User) as Users
        by _time host Process
| where Execution_Count >= 5
| sort - Execution_Count
```

### 5.5 Investigate Process Termination

```spl
index=* EventCode=5
| table _time host Image ProcessId User
| sort - _time
```

### 5.6 Review Windows Process Creation Auditing

```spl
index=* EventCode=4688
| table _time host NewProcessName
        CreatorProcessName ProcessId SubjectUserName
| sort - _time
```

## 6. Detailed Investigation Procedure

### Step 1: Identify the Process

- Search Sysmon Event ID 1.
- Identify the process name and executable path.
- Record the process ID.
- Determine which user launched it.

### Step 2: Review the Executable Location

- Examine the full executable path.
- Determine whether it is located in a standard application directory.
- Check whether the path is unusual for the process.
- Record relevant file details where available.

### Step 3: Investigate Parent-Child Relationships

- Identify the parent process.
- Review the process hierarchy.
- Examine unexpected application-to-command-interpreter relationships.
- Correlate timestamps and process IDs.

### Step 4: Examine Command-Line Information

- Review available command-line arguments.
- Identify unusual execution parameters.
- Determine whether the process was launched interactively or by another application.
- Consider legitimate administrative explanations.

### Step 5: Correlate Related Events

- Review process termination events.
- Investigate associated PowerShell activity.
- Review network connection events where available.
- Search for related file and registry activity if collected.

### Step 6: Determine the Outcome

Classify the activity as benign, suspicious, confirmed, or inconclusive based on the available evidence.

## 7. MITRE ATT&CK Mapping

| Technique | Description | Relevance |
|---|---|---|
| T1059 | Command and Scripting Interpreter | Investigate execution through command interpreters |
| T1059.001 | PowerShell | Relevant when PowerShell is involved |
| T1204.002 | Malicious File | Contextual reference when execution follows user interaction with a malicious file |

Reference: https://attack.mitre.org/techniques/T1059/

These mappings are investigative references, not proof that the observed process represents an attack.

## 8. Potential Indicators

- Executables launched from unusual directories.
- Unexpected parent-child process relationships.
- Processes with unusual command-line arguments.
- Unexpected execution under privileged accounts.
- Unusual repeated process creation.
- Process execution correlated with suspicious network activity.

## 9. Severity Assessment

| Finding | Suggested Severity |
|---|---|
| Expected application execution | Informational |
| Unusual process path | Medium |
| Suspicious process relationship with supporting indicators | High |
| Confirmed malicious process execution | Critical |

## 10. Investigation Evidence

| Evidence ID | Description |
|---|---|
| CASE003-01 | Sysmon Event ID 1 process creation |
| CASE003-02 | Executable path investigation |
| CASE003-03 | Parent-child process analysis |
| CASE003-04 | Splunk process frequency investigation |
| CASE003-05 | Process termination or correlated event analysis |

Recommended location:

`evidence/investigation-timelines/CASE-003-Process-Execution/`

Capture actual results from your own lab.

## 11. Incident Investigation Report

| Field | Result |
|---|---|
| Case ID | CASE-003 |
| Affected Host | Populate from evidence |
| Process Name | Populate from evidence |
| Executable Path | Populate from evidence |
| Parent Process | Populate from evidence |
| Executing User | Populate from evidence |
| Suspicious Activity | Yes / No / Inconclusive |
| MITRE Technique | To be determined |
| Final Severity | To be determined |
| Investigation Status | Pending validation |

### Analyst Findings

**Observed Activity:** Describe the process execution event.

**Evidence Analysis:** Explain the executable path, parent process, command line, and related events.

**Risk Assessment:** Determine the potential impact.

**Investigation Conclusion:** Record the final classification.

**Recommended Actions:** Document the appropriate response.

## 12. Recommended Response Actions

1. Preserve the relevant process creation events.
2. Validate the executable and its location.
3. Investigate the parent process.
4. Review related command-line activity.
5. Examine correlated network and file activity.
6. Escalate suspicious findings to the appropriate security team.
7. Follow authorized endpoint containment procedures if required.
8. Document all findings.

Do not terminate or delete a process solely because its name or path looks unusual.

## 13. Lessons Learned

- Process creation telemetry provides important endpoint visibility.
- Parent-child relationships help analysts understand execution context.
- Executable paths should be evaluated against expected application behaviour.
- Command-line analysis improves investigation quality.
- Process events should be correlated with other endpoint telemetry.
- Contextual evidence is necessary before declaring an incident.

## 14. Final Conclusion

This investigation demonstrates how a SOC analyst can use Sysmon and Splunk Enterprise to examine suspicious process execution.

By reviewing process creation, executable locations, command-line arguments, parent-child relationships, and related endpoint events, the analyst can assess potential security risks and produce a structured investigation report.

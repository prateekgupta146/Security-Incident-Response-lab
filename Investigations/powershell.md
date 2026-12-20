# Case 02: Suspicious PowerShell Execution Investigation

## 1. Case Overview

This investigation focuses on identifying and analyzing potentially suspicious PowerShell execution on a Windows endpoint.

PowerShell is a legitimate Windows administration tool, but attackers may abuse it to execute scripts, perform reconnaissance, retrieve remote content, or execute commands while attempting to evade security monitoring.

This investigation uses Sysmon process telemetry, Windows PowerShell logging, and Splunk Enterprise to examine command-line activity and script execution.

**Case ID:** CASE-002  
**Incident Reference:** IR-002  
**Incident Category:** Suspicious Script Execution  
**Investigation Type:** PowerShell Activity Analysis  
**Severity:** Medium (initial assessment; subject to findings)  
**SIEM:** Splunk Enterprise  
**Telemetry:** Sysmon, PowerShell Operational Logs, Windows Security Logs  
**MITRE ATT&CK:** T1059.001 – PowerShell

## 2. Investigation Objectives

- Identify PowerShell process execution.
- Examine PowerShell command-line arguments.
- Investigate potentially suspicious execution flags.
- Review PowerShell Script Block Logging.
- Identify unusual parent-child process relationships.
- Correlate PowerShell activity with endpoint telemetry.
- Assess whether the activity is legitimate or suspicious.
- Document investigation findings.

## 3. Alert Description

**Alert Name:** Potentially Suspicious PowerShell Execution

**Alert Condition:** PowerShell execution containing unusual command-line arguments or script content requiring investigation.

Relevant events:

| Event ID | Source | Purpose |
|---|---|---|
| 1 | Sysmon | Process creation |
| 4103 | PowerShell Operational | Module logging, if enabled |
| 4104 | PowerShell Operational | Script block logging |
| 4688 | Windows Security | Process creation, if auditing enabled |

A suspicious-looking command-line argument is not sufficient to confirm malicious execution.

## 4. Initial Alert Triage

Collect:

| Field | Investigation Purpose |
|---|---|
| Timestamp | Establish when execution occurred |
| Host | Identify affected endpoint |
| Process Image | Confirm PowerShell executable |
| Command Line | Review executed arguments |
| Parent Process | Identify the process that launched PowerShell |
| User | Identify the executing account |
| Script Content | Review logged script blocks where available |
| Process ID | Correlate related telemetry |

Initial questions:

1. Was PowerShell execution expected?
2. Which user launched the process?
3. What was the parent process?
4. Were unusual execution flags present?
5. Was script block logging available?
6. Did related suspicious endpoint activity occur?

## 5. Splunk Investigation Queries

Validate your index, sourcetype, and field names before running these searches.

### 5.1 Identify PowerShell Process Creation

```spl
index=* EventCode=1
| eval Process=coalesce(Image, NewProcessName, process_name)
| where like(lower(Process), "%powershell.exe%")
    OR like(lower(Process), "%pwsh.exe%")
| table _time host Process ProcessId ParentImage ParentProcessId User CommandLine
| sort - _time
```

### 5.2 Examine PowerShell Command-Line Arguments

```spl
index=* EventCode IN (1,4688)
| eval Process=coalesce(Image, NewProcessName, process_name)
| eval CommandLine=coalesce(CommandLine, Process_Command_Line, process)
| where like(lower(Process), "%powershell.exe%")
    OR like(lower(Process), "%pwsh.exe%")
| table _time host Process CommandLine User ParentImage
| sort - _time
```

### 5.3 Investigate Script Block Logging

```spl
index=* EventCode=4104
| eval ScriptContent=coalesce(ScriptBlockText, Message, _raw)
| table _time host ScriptContent
| sort - _time
```

### 5.4 Search for Potentially Suspicious Script Keywords

```spl
index=* EventCode=4104
| eval ScriptContent=lower(coalesce(ScriptBlockText, Message, _raw))
| where match(ScriptContent,
    "(downloadstring|invoke-webrequest|start-bitstransfer|frombase64string|invoke-expression)")
| table _time host ScriptBlockText Message
| sort - _time
```

### 5.5 Investigate PowerShell Parent Processes

```spl
index=* EventCode=1
| eval Process=coalesce(Image, NewProcessName, process_name)
| where like(lower(Process), "%powershell.exe%")
    OR like(lower(Process), "%pwsh.exe%")
| stats count values(CommandLine) as Commands
        values(ParentImage) as Parent_Processes
        by host User Process
| sort - count
```

## 6. Detailed Investigation Procedure

### Step 1: Identify PowerShell Execution

- Search for Sysmon Event ID 1.
- Identify PowerShell executable paths.
- Record timestamps and process IDs.
- Identify the executing user.

### Step 2: Examine Command-Line Arguments

- Review command-line parameters.
- Identify encoded-command arguments.
- Look for hidden-window or execution-policy options.
- Determine whether the command is expected administrative activity.

### Step 3: Examine Parent-Child Relationships

- Identify the parent process.
- Determine whether PowerShell was launched by an expected application.
- Investigate unusual process chains.
- Correlate the parent process with other events.

### Step 4: Review Script Block Logging

- Search for Event ID 4104.
- Examine available script content.
- Identify suspicious commands or unexpected operations.
- Record relevant timestamps and script details.

### Step 5: Correlate Endpoint Activity

- Review process creation events.
- Check for related network connections.
- Examine associated file activity where available.
- Investigate other suspicious activity around the same time.

### Step 6: Determine the Outcome

Classify the investigation as:

- Benign administrative activity.
- Suspicious PowerShell activity.
- Confirmed security incident.
- Inconclusive due to insufficient telemetry.

## 7. MITRE ATT&CK Mapping

| Technique | Description |
|---|---|
| T1059 | Command and Scripting Interpreter |
| T1059.001 | PowerShell |

Reference: https://attack.mitre.org/techniques/T1059/001/

## 8. Potential Indicators

- Unexpected PowerShell execution.
- Unusual parent-child process relationships.
- Encoded command-line arguments.
- Hidden execution options.
- Unexpected download-related commands.
- Suspicious script block content.
- PowerShell activity followed by unusual network communication.

These indicators require investigation and do not independently prove malicious execution.

## 9. Severity Assessment

| Finding | Suggested Severity |
|---|---|
| Expected administrative PowerShell activity | Informational |
| Unusual command-line arguments | Medium |
| Suspicious script content with supporting evidence | High |
| Confirmed malicious execution with compromise indicators | Critical |

## 10. Investigation Evidence

Capture genuine evidence from your Windows and Splunk environment.

| Evidence ID | Description |
|---|---|
| CASE002-01 | PowerShell process creation search |
| CASE002-02 | Command-line investigation |
| CASE002-03 | PowerShell Script Block Logging |
| CASE002-04 | Parent-child process investigation |
| CASE002-05 | Correlated endpoint investigation |

Recommended location:

`evidence/investigation-timelines/CASE-002-PowerShell/`

Do not invent script execution results or present illustrative data as actual evidence.

## 11. Incident Investigation Report

| Field | Result |
|---|---|
| Case ID | CASE-002 |
| Affected Host | Populate from evidence |
| Executing User | Populate from evidence |
| PowerShell Process | Populate from evidence |
| Parent Process | Populate from evidence |
| Suspicious Arguments | Yes / No / Inconclusive |
| Event ID 4104 Available | Yes / No |
| MITRE Technique | T1059.001 |
| Final Severity | To be determined |
| Investigation Status | Pending validation |

### Analyst Findings

**Observed Activity:** Document the PowerShell execution observed.

**Evidence Analysis:** Explain the command-line arguments, parent process, and script content.

**Risk Assessment:** Determine whether the activity presents a security concern.

**Investigation Conclusion:** Record the final classification.

**Recommended Actions:** Document appropriate response steps.

## 12. Recommended Response Actions

If suspicious or unauthorized PowerShell activity is supported by evidence:

1. Preserve relevant process and script logs.
2. Validate the activity with the account owner or IT team.
3. Investigate associated processes.
4. Review related network and file activity.
5. Escalate confirmed suspicious activity.
6. Follow organizational endpoint containment procedures where authorized.
7. Document the incident and preserve supporting evidence.

## 13. Lessons Learned

- PowerShell activity requires contextual investigation.
- Command-line monitoring improves endpoint visibility.
- Parent-child process relationships support triage.
- Script Block Logging provides useful investigative context.
- SIEM correlation helps connect related events.
- Suspicious command-line patterns must not automatically be treated as confirmed attacks.

## 14. Final Conclusion

This investigation demonstrates how a SOC analyst can investigate potentially suspicious PowerShell activity using Sysmon, Windows PowerShell logs, and Splunk Enterprise.

The process combines command-line analysis, script inspection, process correlation, and evidence-based risk assessment to determine whether PowerShell activity is legitimate or potentially malicious.

# IR-002: Suspicious PowerShell Execution Simulation

## 1. Incident Overview

### Incident ID
IR-002

### Incident Name
Suspicious PowerShell Execution

### Incident Category
Endpoint Execution and Command-Line Activity

### Initial Severity
Medium – Initial Assessment

### Primary Monitoring Sources
- Microsoft Sysmon
- Windows PowerShell Logging
- Windows Event Logs
- Splunk Enterprise

### Relevant Event IDs
- Sysmon Event ID 1 – Process Creation
- Windows PowerShell Event ID 4103 – Module Logging, when enabled
- Windows PowerShell Event ID 4104 – Script Block Logging, when enabled
- Windows Security Event ID 4688 – Process Creation, when auditing is enabled

## 2. Objective

The objective of this simulation is to understand how suspicious PowerShell execution can be identified and investigated using endpoint telemetry and centralized SIEM monitoring.

The exercise demonstrates:

- PowerShell process monitoring.
- Command-line examination.
- Windows PowerShell logging.
- Sysmon process creation analysis.
- Splunk-based detection.
- Investigation of suspicious command execution patterns.

All activities will use harmless commands within the authorized Windows laboratory environment.

## 3. Attack Scenario

A Windows endpoint records an unusual PowerShell execution event.

The command-line information contains activity that requires further investigation.

A SOC analyst reviews the process creation record, examines the associated command line, identifies the parent process, and checks whether additional PowerShell logging information is available.

The analyst then determines whether the activity is legitimate administration or potentially suspicious execution.

The presence of PowerShell alone does not establish malicious activity.

## 4. MITRE ATT&CK Mapping

| Technique ID | Technique | Relevance |
|---|---|---|
| T1059.001 | PowerShell | Command and scripting interpreter |
| T1059 | Command and Scripting Interpreter | Broader execution technique |

The technique mapping provides a classification reference for the observed execution behaviour.

It does not establish that a malicious attack occurred.

## 5. Lab Requirements

- Windows 11 monitored endpoint.
- Sysmon operational.
- Splunk Enterprise.
- Sysmon Event ID 1 collection.
- PowerShell available.
- Windows PowerShell logging available for additional investigation, if enabled.

## 6. Simulation Procedure

### Step 1: Verify PowerShell Availability

Open Windows PowerShell on the monitored Windows endpoint.

Verify that PowerShell starts normally.

Record the current time before performing the controlled test.

### Step 2: Generate Benign PowerShell Activity

Run the following harmless command:

```powershell
Get-Date
```

Next, run:

```powershell
Get-Process | Select-Object -First 5
```

Finally, run:

```powershell
Get-Service | Select-Object -First 5
```

These commands retrieve ordinary system information and do not modify system settings.

They provide controlled PowerShell process execution activity for telemetry validation.

### Step 3: Generate a Distinctive Test Command Line

Run the following command:

```powershell
powershell.exe -NoProfile -Command "Get-Date"
```

This creates a PowerShell process with a recognizable command-line pattern.

The use of `-NoProfile` is not inherently malicious. It is included only to create a distinct test command line for investigation.

### Step 4: Verify Sysmon Process Creation

Open:

Windows Event Viewer → Applications and Services Logs → Microsoft → Windows → Sysmon → Operational

Locate Sysmon Event ID 1.

Inspect the following fields:

- UtcTime
- Image
- CommandLine
- ParentImage
- ParentCommandLine
- ProcessId
- ParentProcessId
- User
- ProcessGuid

Record the actual event information.

### Step 5: Verify PowerShell Logging

If PowerShell logging is enabled, inspect:

Windows Event Viewer → Applications and Services Logs → Microsoft → Windows → PowerShell → Operational

Relevant events include:

- Event ID 4103 – Module Logging.
- Event ID 4104 – Script Block Logging.

Review the available records and identify the test commands where they are recorded.

If these events are not available, document the logging configuration rather than claiming that the activity was captured.

## 7. Splunk Investigation Queries

### 7.1 Search PowerShell Process Creation

```spl
index=* EventCode=1
| search Image="*powershell.exe"
    OR Image="*pwsh.exe"
| table _time host Image CommandLine
        ParentImage ParentCommandLine User
| sort - _time
```

Purpose:

- Identify PowerShell process creation.
- Review command-line arguments.
- Examine parent process information.
- Identify the user associated with execution.

### 7.2 Search for Distinctive Command-Line Patterns

```spl
index=* EventCode=1
| search Image="*powershell.exe"
    OR Image="*pwsh.exe"
| search CommandLine="*-NoProfile*"
| table _time host Image CommandLine
        ParentImage User
| sort - _time
```

Purpose:

- Identify the controlled test command.
- Examine its command-line information.
- Review associated process context.

The presence of `-NoProfile` is not sufficient to classify an event as malicious.

### 7.3 Search PowerShell Script Block Events

If Event ID 4104 is collected:

```spl
index=* EventCode=4104
| table _time host EventCode
        Message ScriptBlockText
| sort - _time
```

Field names may differ depending on the event input and field extraction.

### 7.4 Search for PowerShell Activity by Host

```spl
index=* EventCode=1
| search Image="*powershell.exe"
    OR Image="*pwsh.exe"
| stats count as execution_count
        values(CommandLine) as command_lines
        values(ParentImage) as parent_processes
        by host User
| sort - execution_count
```

Purpose:

- Summarize PowerShell process creation.
- Identify the associated host and user.
- Examine command-line variations.
- Support initial investigation.

## 8. Detection Logic

The detection objective is to identify PowerShell execution with command-line characteristics that may warrant additional investigation.

Example SPL:

```spl
index=* EventCode=1
| search Image="*powershell.exe"
    OR Image="*pwsh.exe"
| eval suspicious_indicator=case(
    match(CommandLine,"(?i)-enc(odedcommand)?"),"Encoded command argument",
    match(CommandLine,"(?i)downloadstring|invoke-webrequest"),"Network retrieval indicator",
    match(CommandLine,"(?i)hidden|windowstyle"),"Hidden-window indicator",
    1=1,"Other PowerShell activity"
)
| table _time host User Image CommandLine
        ParentImage suspicious_indicator
| sort - _time
```

This is a triage-oriented example, not proof of compromise.

The command-line indicators must be investigated in context because legitimate administrative tools and scripts can use similar arguments or functions.

The detection should be tuned against the actual environment and tested for false positives.

## 9. Investigation Checklist

The SOC analyst should examine:

1. Which host generated the PowerShell event?
2. Which user account executed the process?
3. What was the complete command line?
4. What was the parent process?
5. Was the process launched interactively or by another application?
6. Were PowerShell logging events available?
7. Was the execution expected or authorized?
8. Were related process or network events recorded?
9. Was there evidence of additional suspicious activity?

## 10. Initial Incident Assessment

The initial classification is suspicious PowerShell execution requiring investigation.

Severity should be reassessed according to the actual evidence.

Potential escalation indicators include:

- Unexpected execution under a privileged account.
- Unusual parent-child process relationships.
- Obfuscated or encoded command content.
- Evidence of unauthorized remote content retrieval.
- Related suspicious process or network activity.
- Execution inconsistent with approved administrative activity.

No single command-line indicator should be treated as conclusive evidence of compromise.

## 11. Evidence Collection

Capture and preserve:

- Actual Sysmon Event ID 1 records.
- Available PowerShell Event ID 4104 records.
- Splunk PowerShell search results.
- Relevant command-line information.
- Parent process information.
- User and host information.
- Event timestamps.

Sensitive information should be redacted before publishing evidence.

## 12. Expected Learning Outcomes

This exercise demonstrates:

- PowerShell process monitoring.
- Sysmon Event ID 1 analysis.
- Command-line investigation.
- Windows PowerShell logging awareness.
- Splunk SPL query development.
- Identification of suspicious execution indicators.
- Parent-child process analysis.
- Initial endpoint incident assessment.

## 13. Completion Criteria

The scenario is considered practically completed when:

- Harmless PowerShell test commands have been executed.
- Corresponding Sysmon process creation events have been verified.
- Available PowerShell logging events have been reviewed.
- Relevant process events are searchable in Splunk.
- The detection query has been tested.
- Command-line and parent process information have been investigated.
- Actual screenshots have been captured.
- Findings have been documented.

## 14. Evidence Checklist

| Evidence ID | Filename | Description |
|---|---|---|
| IR002-01 | powershell-test-execution.png | Actual harmless PowerShell test activity |
| IR002-02 | sysmon-powershell-process-event.png | Actual Sysmon Event ID 1 record |
| IR002-03 | powershell-script-block-event.png | Actual Event ID 4104, if available |
| IR002-04 | splunk-powershell-detection.png | Splunk process creation search results |
| IR002-05 | powershell-investigation-analysis.png | Actual command-line and parent process analysis |

## 15. Conclusion

The IR-002 simulation demonstrates how PowerShell execution can be monitored and investigated using Sysmon, Windows PowerShell logging, and Splunk Enterprise.

The exercise provides practical experience in endpoint process monitoring, command-line analysis, detection engineering, and investigation of potentially suspicious scripting activity.

The final incident classification must be supported by actual endpoint telemetry and investigation findings.

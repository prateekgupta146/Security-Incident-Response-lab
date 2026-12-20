# IR-003: Suspicious Process Execution Simulation

## 1. Incident Overview

### Incident ID
IR-003

### Incident Name
Suspicious Process Execution

### Incident Category
Endpoint Process Execution

### Initial Severity
Medium – Initial Assessment

### Primary Monitoring Sources
- Microsoft Sysmon
- Windows Security Event Logs
- Splunk Enterprise
- Windows Event Viewer

### Relevant Event IDs
- Sysmon Event ID 1 – Process Creation
- Sysmon Event ID 5 – Process Terminated
- Sysmon Event ID 7 – Image Loaded, when enabled
- Windows Security Event ID 4688 – Process Creation, when auditing is enabled

## 2. Objective

The objective of this simulation is to identify and investigate potentially suspicious process execution on a Windows endpoint.

The exercise demonstrates how a SOC analyst can use endpoint telemetry to examine executable paths, process relationships, command-line arguments, execution context, and associated events.

The simulation uses harmless Windows applications and commands. No malware or destructive payloads are required.

## 3. Attack Scenario

A Windows endpoint records an unusual process creation event.

The process is identified for further investigation because its execution context, parent process, command-line arguments, or executable location requires additional review.

The SOC analyst investigates:

- The executable name and path.
- The process command line.
- The parent process.
- The associated user account.
- The execution timestamp.
- Related endpoint events.
- Whether the process is expected and authorized.

An unusual process name or location alone does not establish malicious execution.

## 4. MITRE ATT&CK Mapping

| Technique ID | Technique | Relevance |
|---|---|---|
| T1059 | Command and Scripting Interpreter | Investigate command-based execution |
| T1059.001 | PowerShell | PowerShell process execution |
| T1204.002 | Malicious File | Contextual reference for execution of a malicious file |

These techniques provide a framework for classifying observed behaviour.

The laboratory exercise does not claim to execute malicious files or demonstrate an actual compromise.

## 5. Lab Requirements

- Windows 11 monitored endpoint.
- Sysmon operational.
- Splunk Enterprise.
- Sysmon Event ID 1 collection.
- Windows Event Viewer.
- Harmless Windows applications and commands.

## 6. Simulation Procedure

### Step 1: Verify Endpoint Monitoring

Before testing:

1. Confirm that Sysmon is running.
2. Open Sysmon Operational in Event Viewer.
3. Verify that Event ID 1 records are available.
4. Confirm that Sysmon events are searchable in Splunk.
5. Record the test start time.

### Step 2: Generate Controlled Process Activity

Open Windows PowerShell and execute the following harmless commands.

Launch Notepad:

```powershell
Start-Process notepad.exe
```

Launch Calculator:

```powershell
Start-Process calc.exe
```

Launch Windows Explorer:

```powershell
Start-Process explorer.exe
```

These commands launch standard Windows applications and do not perform destructive operations.

### Step 3: Examine Process Relationships

Use the following command to inspect process information:

```powershell
Get-CimInstance Win32_Process |
Select-Object ProcessId, ParentProcessId,
Name, ExecutablePath
```

Review the available process information.

Note that process IDs can change and may be reused. A process relationship should be examined using the available timestamps and process identifiers.

### Step 4: Verify Sysmon Process Creation

Open:

Windows Event Viewer → Applications and Services Logs → Microsoft → Windows → Sysmon → Operational

Locate Event ID 1 records corresponding to the test activity.

Examine:

- Image.
- CommandLine.
- ProcessId.
- ParentImage.
- ParentProcessId.
- User.
- UtcTime.
- ProcessGuid.
- ParentProcessGuid.

Record the actual observations.

### Step 5: Review Related Process Events

If available, examine:

- Event ID 5 – Process Terminated.
- Event ID 7 – Image Loaded.
- Windows Event ID 4688 – Process Creation.

These records can provide additional context for the investigation.

Event availability depends on the active monitoring and auditing configuration.

## 7. Splunk Investigation Queries

### 7.1 Search Process Creation Events

```spl
index=* EventCode=1
| table _time host Image CommandLine
        ProcessId ParentImage ParentProcessId
        User ProcessGuid ParentProcessGuid
| sort - _time
```

Purpose:

- Identify newly created processes.
- Review executable paths.
- Examine command-line arguments.
- Identify parent processes.
- Examine process identifiers.

### 7.2 Search for Selected Windows Applications

```spl
index=* EventCode=1
| search Image="*notepad.exe"
    OR Image="*calc.exe"
    OR Image="*explorer.exe"
| table _time host Image CommandLine
        ParentImage ParentProcessId User
| sort - _time
```

Purpose:

- Identify the controlled test processes.
- Review their execution context.
- Examine parent process information.

### 7.3 Examine Process Creation Frequency

```spl
index=* EventCode=1
| stats count as process_count
        values(Image) as process_images
        values(ParentImage) as parent_processes
        by host User
| sort - process_count
```

Purpose:

- Summarize process creation activity.
- Identify hosts and users associated with execution.
- Review frequently observed process images.

High process counts do not automatically indicate malicious activity.

### 7.4 Examine Process Termination Events

```spl
index=* EventCode=5
| table _time host Image ProcessId ProcessGuid
| sort - _time
```

Purpose:

- Examine process termination records.
- Correlate available process identifiers.
- Review process activity timelines.

## 8. Detection Logic

The following example provides a starting point for identifying process execution from unusual locations.

```spl
index=* EventCode=1
| eval image_lower=lower(Image)
| eval suspicious_path=if(
    match(image_lower,"\\\\(temp|downloads)\\\\"),
    "Review executable location",
    "Other location"
)
| where suspicious_path="Review executable location"
| table _time host User Image CommandLine
        ParentImage suspicious_path
| sort - _time
```

This is a triage example.

An executable running from a temporary or download directory is not automatically malicious. Legitimate installers and applications may execute from these locations.

Additional investigation is required, including:

- File reputation.
- Digital signature.
- Parent process.
- Command-line arguments.
- User context.
- Related endpoint events.

## 9. Investigation Checklist

The SOC analyst should investigate:

1. What process was created?
2. What was its executable path?
3. Which user account initiated execution?
4. What was the parent process?
5. Was the command line expected?
6. Was the executable located in an unusual directory?
7. Was the file digitally signed?
8. Were related network connections observed?
9. Was the process terminated?
10. Is the execution consistent with normal system activity?

## 10. Initial Incident Assessment

The incident should initially be classified as suspicious process execution requiring investigation.

Potential escalation indicators include:

- Execution from an unusual location.
- Unexpected parent-child process relationships.
- Unusual command-line arguments.
- Unknown or unsigned executables.
- Unexpected execution under a privileged account.
- Related suspicious network or file activity.

Final severity must be determined using the actual evidence.

## 11. Evidence Collection

Capture and preserve:

- Sysmon Event ID 1 records.
- Related Event ID 5 records, if available.
- Relevant Event ID 7 records, if enabled.
- Windows Event ID 4688 records, if enabled.
- Splunk process investigation results.
- Executable paths.
- Command-line information.
- Parent process details.
- Event timestamps.

Sensitive information should be redacted before GitHub publication.

## 12. Expected Learning Outcomes

This exercise demonstrates:

- Endpoint process monitoring.
- Sysmon Event ID 1 analysis.
- Parent-child process investigation.
- Process execution path analysis.
- Command-line examination.
- SPL-based process detection.
- Event correlation.
- Initial endpoint incident classification.

## 13. Completion Criteria

The scenario is considered practically completed when:

- Harmless Windows process activity has been generated.
- Actual Sysmon Event ID 1 records have been identified.
- Process relationships have been examined.
- Corresponding events are searchable in Splunk.
- The process detection query has been tested.
- Relevant process information has been documented.
- Actual screenshots have been captured.
- Investigation findings have been recorded.

## 14. Evidence Checklist

| Evidence ID | Filename | Description |
|---|---|---|
| IR003-01 | controlled-process-execution.png | Harmless test applications launched |
| IR003-02 | sysmon-process-creation.png | Actual Sysmon Event ID 1 record |
| IR003-03 | process-parent-child-analysis.png | Actual parent-child process information |
| IR003-04 | splunk-process-investigation.png | Splunk process creation search results |
| IR003-05 | process-detection-results.png | Results of the process detection query |

## 15. Conclusion

The IR-003 simulation demonstrates how suspicious process execution can be identified and investigated through Sysmon endpoint telemetry and Splunk SIEM analysis.

The exercise provides practical experience in process monitoring, executable path examination, parent-child process correlation, detection query development, and endpoint investigation.

The final assessment must be based on actual observed events and supporting evidence.

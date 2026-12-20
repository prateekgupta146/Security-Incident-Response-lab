# Sysmon Configuration – Security Incident Response Lab

## 1. Introduction

Microsoft Sysmon (System Monitor) is an endpoint monitoring utility used to record detailed information about selected system activities on Windows systems.

Within the Security Incident Response Lab, Sysmon provides endpoint telemetry that supports the investigation of suspicious process execution, network connections, file activities, registry modifications, and other security-related behaviours.

The collected Sysmon events are made available for analysis through Windows Event Viewer and the configured Splunk log collection mechanism.

## 2. Purpose of Sysmon

The primary purpose of Sysmon in this project is to improve endpoint visibility and provide additional information for security investigations.

Sysmon supports the following activities:

- Process creation monitoring.
- Parent-child process relationship analysis.
- Command-line activity examination.
- Network connection monitoring.
- File creation monitoring.
- Registry modification analysis.
- DNS query investigation.
- Endpoint activity correlation.

Sysmon complements standard Windows Security Event Logs by providing additional telemetry.

## 3. Sysmon Installation and Verification

Sysmon must be installed and operational on the Windows endpoint.

The existing installation will be verified before any configuration changes are made.

### 3.1 Service Verification

Steps:

1. Open Windows Services.
2. Locate the installed Sysmon service.
3. Inspect its current status.
4. Confirm that the service is running.
5. Record the service information.

The service name may vary depending on the Sysmon installation method and version.

### 3.2 Event Channel Verification

Steps:

1. Open Windows Event Viewer.
2. Navigate to Applications and Services Logs.
3. Expand Microsoft.
4. Expand Windows.
5. Locate Sysmon.
6. Open the Operational event channel.
7. Verify that event records are available.

The Operational channel is the primary location for reviewing Sysmon-generated events.

## 4. Sysmon Event Identification

The following Sysmon event IDs are relevant to the project.

| Event ID | Event Type | Investigation Purpose |
|---|---|---|
| 1 | Process Creation | Identify newly created processes |
| 3 | Network Connection | Investigate process-related network activity |
| 5 | Process Terminated | Review process termination |
| 7 | Image Loaded | Examine loaded executable images |
| 11 | File Created | Investigate file creation |
| 12 | Registry Object Created or Deleted | Examine registry object modifications |
| 13 | Registry Value Set | Investigate registry value changes |
| 22 | DNS Query | Examine DNS resolution activity |

Event generation depends on the active Sysmon configuration. Not every event type is necessarily enabled.

## 5. Relevant Sysmon Event Analysis

### 5.1 Process Creation – Event ID 1

Event ID 1 records process creation activities.

Important fields include:

- UtcTime
- ProcessGuid
- ProcessId
- Image
- CommandLine
- ParentImage
- ParentCommandLine
- User
- Hashes

Investigation applications:

- Identify suspicious executable launches.
- Examine command-line arguments.
- Identify parent-child process relationships.
- Investigate unusual execution paths.
- Correlate process activity with other events.

### 5.2 Network Connection – Event ID 3

Event ID 3 records network connections when network connection monitoring is enabled.

Important fields include:

- UtcTime
- ProcessGuid
- ProcessId
- Image
- SourceIp
- SourcePort
- DestinationIp
- DestinationPort
- Protocol

Investigation applications:

- Identify the process associated with a connection.
- Examine remote destination information.
- Investigate unusual outbound connections.
- Correlate process creation with network activity.

### 5.3 File Creation – Event ID 11

Event ID 11 records file creation activities.

Important fields include:

- UtcTime
- Image
- TargetFilename
- ProcessGuid
- ProcessId

Investigation applications:

- Identify newly created files.
- Examine the process responsible for file creation.
- Investigate unexpected file activity.
- Correlate file creation with process execution.

### 5.4 Registry Modification – Events 12 and 13

These events provide visibility into selected registry modifications.

Investigation applications:

- Examine registry object creation or deletion.
- Identify registry value modifications.
- Investigate unexpected configuration changes.
- Review possible persistence-related behaviour.

### 5.5 DNS Query – Event ID 22

Event ID 22 records DNS query activity when configured.

Investigation applications:

- Identify queried domain names.
- Review DNS activity associated with processes.
- Investigate unexpected domain resolution.
- Correlate DNS activity with network events.

## 6. Sysmon Configuration Review

Sysmon uses configuration rules to determine which activities are recorded.

The active configuration should be reviewed before modifying it.

Review the following:

- Process creation monitoring.
- Network connection monitoring.
- File creation monitoring.
- Registry monitoring.
- DNS query monitoring.
- Event filtering rules.
- Exclusion rules.
- Configuration version and update history.

Configuration changes should be made carefully because overly restrictive filters may prevent relevant events from being recorded.

## 7. Sysmon Configuration Example

The following is an illustrative configuration excerpt demonstrating process creation monitoring.

It is not intended to replace the existing configuration without reviewing its rules and compatibility.

```xml
<Sysmon schemaversion="4.90">
  <EventFiltering>

    <ProcessCreate onmatch="exclude">
    </ProcessCreate>

  </EventFiltering>
</Sysmon>
```

The configuration schema version must match the installed Sysmon version. A complete production configuration requires appropriate event filtering and validation.

## 8. Practical Sysmon Validation

The following checks will be performed to validate endpoint telemetry.

### Validation 1: Process Creation

1. Open a Windows PowerShell window.
2. Execute a harmless command such as:

```powershell
Get-Date
```

3. Locate the corresponding PowerShell process creation event in Sysmon Operational.
4. Examine the process image and command-line fields.
5. Record the event timestamp.

### Validation 2: File Creation

1. Create a harmless test text file in a designated laboratory folder.
2. Locate the corresponding Sysmon Event ID 11, if file creation monitoring is enabled.
3. Examine the target filename.
4. Identify the process responsible for the activity.

### Validation 3: Network Connection

1. Perform an authorized connection to a trusted test destination.
2. Inspect Sysmon Operational for Event ID 3.
3. Verify the destination address and process information.
4. Confirm whether network monitoring is enabled.

If the relevant event is not available, review the active configuration before concluding that the activity was not recorded.

## 9. Sysmon-to-Splunk Integration

Sysmon events are expected to be available in Splunk through the configured Windows event collection mechanism.

The following information should be validated:

- Sysmon Operational channel availability.
- Collection configuration.
- Event forwarding or input status.
- Event source identification.
- Event timestamps.
- Host identification.
- Sysmon Event ID extraction.

Detailed ingestion verification is documented in `log-collection.md`.

## 10. Practical Implementation Evidence

The following actual screenshots should be captured.

| Screenshot ID | Filename | Evidence |
|---|---|---|
| SYS-01 | sysmon-service-running.png | Sysmon service status |
| SYS-02 | sysmon-operational-events.png | Sysmon Operational event channel |
| SYS-03 | sysmon-process-creation.png | Actual Event ID 1 record |
| SYS-04 | sysmon-network-event.png | Actual Event ID 3 record, if enabled |
| SYS-05 | sysmon-configuration-review.png | Reviewed configuration or relevant settings |

### Screenshot Requirements

- Capture actual Event Viewer records.
- Show relevant event IDs.
- Keep event details readable.
- Avoid exposing sensitive account or system information.
- Do not create synthetic screenshots to represent actual Sysmon output.

If a particular event type is not enabled, record that limitation and verify the configuration before changing it.

## 11. Security Considerations

- Keep monitoring within authorized laboratory systems.
- Avoid modifying the active configuration without reviewing its existing settings.
- Preserve relevant logs during investigations.
- Protect collected event records.
- Avoid unnecessary collection of sensitive personal information.
- Validate the impact of configuration changes.
- Confirm that Sysmon continues operating after modifications.

## 12. Conclusion

Sysmon provides detailed endpoint telemetry for the Security Incident Response Lab.

By monitoring relevant process, file, registry, network, and DNS activities, Sysmon improves the available information for investigating security incidents.

Its integration with Splunk supports centralized event analysis, suspicious activity detection, and incident investigation throughout the project.

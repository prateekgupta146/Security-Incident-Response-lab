# Lab Architecture – Security Incident Response Lab

## 1. Architecture Overview

The Security Incident Response Lab uses a controlled Windows-based endpoint monitoring architecture to support security event collection, SIEM monitoring, incident detection, investigation, and response activities.

The architecture is designed around a monitored Windows endpoint, Sysmon telemetry, Windows Security Event Logs, and Splunk Enterprise.

The collected security events are forwarded to Splunk for centralized monitoring, searching, correlation, and investigation.

Kali Linux is available as an optional testing system for selected authorized laboratory activities. It is not a mandatory component of the core architecture.

## 2. Architecture Components

### 2.1 Windows 11 Endpoint

**Role:** Primary monitored endpoint.

The Windows 11 system acts as the main endpoint where controlled security-related activities are performed.

Responsibilities include:

- Generating Windows Security Event Logs.
- Executing controlled process and PowerShell activities.
- Producing authentication-related events.
- Recording account and group membership changes.
- Generating endpoint network activity.
- Supporting investigation and remediation procedures.

### 2.2 Sysmon

**Role:** Detailed endpoint telemetry collection.

Sysmon provides additional visibility into endpoint activities that may not be sufficiently represented by standard Windows Security logs.

Relevant Sysmon event types include:

| Event ID | Event Description | Investigation Use |
|---|---|---|
| 1 | Process Creation | Analyze process execution |
| 3 | Network Connection | Investigate network activity |
| 5 | Process Terminated | Review process termination |
| 7 | Image Loaded | Examine image loading activity, when configured |
| 11 | File Created | Investigate file creation |
| 12 | Registry Object Created or Deleted | Analyze registry changes |
| 13 | Registry Value Set | Investigate registry modifications |
| 22 | DNS Query | Examine DNS activity |

Event availability depends on the Sysmon configuration and the activity generated.

### 2.3 Windows Security Event Logs

**Role:** Authentication, account management, and security auditing.

Windows Security Event Logs provide visibility into important security-related activities.

Relevant event IDs include:

| Event ID | Event Description |
|---|---|
| 4624 | Successful Logon |
| 4625 | Failed Logon |
| 4634 | Account Logoff |
| 4648 | Logon Using Explicit Credentials |
| 4672 | Special Privileges Assigned to New Logon |
| 4688 | Process Creation, when auditing is enabled |
| 4720 | User Account Created |
| 4728 | Member Added to Security-Enabled Global Group |
| 4732 | Member Added to Security-Enabled Local Group |
| 4738 | User Account Changed |
| 4740 | User Account Locked Out |

Event generation and visibility depend on the applicable Windows auditing policies and system configuration.

### 2.4 Splunk Enterprise

**Role:** Centralized security monitoring and investigation.

Splunk Enterprise acts as the primary SIEM platform.

Responsibilities include:

- Receiving Windows and Sysmon events.
- Indexing collected telemetry.
- Searching and analyzing security events.
- Developing custom SPL detection queries.
- Correlating related security activities.
- Supporting investigation and reporting.
- Providing visual monitoring through search results and dashboards where implemented.

### 2.5 Kali Linux

**Role:** Optional authorized security testing system.

Kali Linux can be used for selected controlled testing activities within the isolated laboratory environment.

Its use is optional. The core incident response scenarios can be performed using the Windows endpoint and Splunk without requiring another operating system.

### 2.6 MITRE ATT&CK

**Role:** Threat behaviour classification.

MITRE ATT&CK provides a structured knowledge base for classifying observed adversary behaviours.

Relevant techniques will be selected based on the actual behaviour observed during each investigation rather than assigning techniques solely because they sound relevant.

## 3. Architecture Data Flow

The general data flow is:

1. Controlled activities are performed on the Windows endpoint.
2. Windows generates applicable Security Event Logs.
3. Sysmon records configured endpoint telemetry.
4. The configured log collection mechanism forwards events to Splunk.
5. Splunk indexes the collected events.
6. The SOC Analyst searches and examines the available telemetry.
7. Suspicious activities are investigated and correlated.
8. Incident response actions are performed where justified.
9. Investigation findings and supporting evidence are documented.

## 4. Logical Architecture Diagram

```text
              CONTROLLED LABORATORY
                       |
                       |
             +-------------------+
             |    Windows 11     |
             | Monitored Endpoint|
             +-------------------+
                       |
              +--------+--------+
              |                 |
              v                 v
       +------------+   +----------------+
       |  Sysmon    |   | Windows Security|
       | Telemetry  |   |   Event Logs    |
       +------------+   +----------------+
              |                 |
              +--------+--------+
                       |
                       v
             +-------------------+
             |  Log Collection   |
             | Configured Input  |
             +-------------------+
                       |
                       v
             +-------------------+
             | Splunk Enterprise |
             | SIEM / Indexing   |
             +-------------------+
                       |
                       v
             +-------------------+
             | Search and Detect |
             | Custom SPL Queries|
             +-------------------+
                       |
                       v
             +-------------------+
             | Incident Analysis |
             | IOC / Event Review|
             +-------------------+
                       |
                       v
             +-------------------+
             | Incident Response |
             | Containment       |
             | Eradication       |
             | Recovery          |
             +-------------------+
                       |
                       v
             +-------------------+
             | Investigation     |
             | Reports & Evidence|
             +-------------------+
```

## 5. Log Collection and Ingestion

The architecture uses the configured Splunk input mechanism to collect endpoint telemetry.

The exact collection method, input configuration, index names, host values, and source types will be documented in the setup folder after verification on the local system.

The following checks will be performed:

- Verify that the Sysmon service is running.
- Verify that the Sysmon Operational log is available.
- Verify that the Windows Security log is available.
- Confirm that the configured Splunk input is active.
- Confirm that events are arriving in Splunk.
- Validate timestamps, host information, and event fields.
- Confirm that the required event types are searchable.

## 6. Security Monitoring Architecture Requirements

The following requirements guide the implementation:

| Requirement | Implementation |
|---|---|
| Endpoint visibility | Sysmon and Windows Security logging |
| Centralized monitoring | Splunk Enterprise |
| Event investigation | Splunk Search and Event Viewer |
| Threat classification | MITRE ATT&CK |
| Incident documentation | GitHub Markdown reports |
| Evidence preservation | Screenshots and relevant event records |
| Response validation | Post-action security event monitoring |

## 7. Architecture Validation

The architecture will be validated through practical checks performed during the setup phase.

Validation evidence will include:

1. Windows endpoint identification.
2. Sysmon service status.
3. Sysmon Operational event records.
4. Windows Security event records.
5. Splunk input configuration.
6. Actual Splunk search results containing endpoint telemetry.
7. Verification of event timestamps and host information.

## 8. Architecture Limitations

The lab is intended for controlled endpoint incident response exercises and does not represent a production enterprise SOC deployment.

The architecture has the following limitations:

- Monitoring is primarily focused on a Windows endpoint.
- Network visibility depends on available endpoint telemetry.
- Sysmon events depend on the active configuration.
- Detection accuracy depends on collected data and SPL logic.
- The lab does not automatically establish that every suspicious event is malicious.
- Some incident scenarios require additional auditing configuration.
- Recovery and containment are performed in a controlled laboratory environment.

These limitations will be considered when evaluating investigation findings and detection results.

# Tools and Technologies – Security Incident Response Lab

## 1. Introduction

The Security Incident Response Lab uses a combination of endpoint monitoring, security event collection, SIEM analysis, threat classification, and documentation technologies.

Each tool serves a specific purpose within the incident detection and response workflow.

The project prioritizes tools that are suitable for a controlled laboratory environment and practical SOC Analyst exercises.

## 2. Primary Technologies

### 2.1 Windows 11

**Category:** Operating System / Endpoint Environment

**Purpose:** Primary monitored endpoint.

Windows 11 provides the environment where controlled security activities are performed and investigated.

**Practical applications:**

- Generate authentication-related security events.
- Perform controlled process execution activities.
- Generate PowerShell execution events.
- Perform account and group membership changes.
- Generate endpoint network connections.
- Inspect Windows Security Event Logs.
- Execute appropriate containment and remediation actions.

**Investigation relevance:**

Windows provides the endpoint telemetry necessary to investigate user activity, authentication events, process execution, and account modifications.

### 2.2 Splunk Enterprise

**Category:** Security Information and Event Management (SIEM)

**Purpose:** Centralized security event monitoring and analysis.

Splunk Enterprise is the primary SIEM platform used to search, analyze, correlate, and investigate collected endpoint telemetry.

**Practical applications:**

- Search Windows Security Event Logs.
- Analyze Sysmon events.
- Develop custom SPL detection queries.
- Identify suspicious authentication patterns.
- Investigate process creation events.
- Correlate related security activities.
- Review investigation results.
- Create visual monitoring dashboards where implemented.

**Investigation relevance:**

Splunk enables the analyst to examine large volumes of endpoint events and identify activities that require further investigation.

### 2.3 Microsoft Sysmon

**Category:** Endpoint Telemetry / System Monitoring

**Purpose:** Detailed endpoint activity monitoring.

Sysmon records selected system activities that support security monitoring and investigation.

**Practical applications:**

- Process creation monitoring.
- Network connection monitoring.
- File creation monitoring.
- Registry activity monitoring.
- DNS query monitoring.
- Process termination monitoring.

**Investigation relevance:**

Sysmon provides additional endpoint visibility that helps identify and correlate suspicious system activities.

### 2.4 Windows Event Viewer

**Category:** Windows Event Management

**Purpose:** Local inspection and validation of Windows event records.

**Practical applications:**

- Inspect Windows Security Event Logs.
- Examine Sysmon Operational events.
- Validate event timestamps.
- Review event IDs and descriptions.
- Compare local event records with Splunk search results.

**Investigation relevance:**

Event Viewer provides a useful source for validating the original endpoint events collected by the SIEM.

### 2.5 Kali Linux

**Category:** Security Testing Operating System

**Purpose:** Optional controlled testing.

Kali Linux is available for selected authorized testing activities within the laboratory environment.

**Practical applications:**

- Support selected controlled security testing exercises.
- Generate permitted test activity within the isolated lab.
- Support additional network investigation scenarios where appropriate.

**Investigation relevance:**

It can provide an additional testing environment, but is not required for the core Windows-based incident response workflow.

## 3. Threat Classification and Investigation Technologies

### 3.1 MITRE ATT&CK

**Category:** Adversary Behaviour Knowledge Base

**Purpose:** Classification of observed security behaviours.

**Practical applications:**

- Identify relevant tactics and techniques.
- Classify observed endpoint activities.
- Support investigation hypotheses.
- Document technique references in incident reports.
- Identify potential detection opportunities.

The project will map only behaviours supported by the actual investigation evidence.

### 3.2 Splunk Search Processing Language (SPL)

**Category:** SIEM Query Language

**Purpose:** Security event searching and detection development.

**Practical applications:**

- Search relevant event IDs.
- Filter suspicious activities.
- Aggregate authentication failures.
- Analyze process execution patterns.
- Identify unusual network activity.
- Correlate event records.
- Develop reusable detection queries.

Example:

```spl
index=* EventCode=4625
| stats count AS failed_attempts
        by Computer, Source_Network_Address
| where failed_attempts >= 5
| sort - failed_attempts
```

This is an initial example. Field names and index selection will be adjusted after validating the actual Splunk data.

### 3.3 PowerShell

**Category:** Windows Automation and Administration

**Purpose:** Controlled activity generation and endpoint administration.

**Practical applications:**

- Generate controlled process execution events.
- Inspect system information.
- Validate account and group configurations.
- Perform selected administrative remediation activities.
- Support incident response verification.

Only safe and authorized commands will be used in the laboratory.

### 3.4 VirusTotal

**Category:** Threat Intelligence and IOC Analysis

**Purpose:** Supporting the analysis of appropriate indicators.

**Practical applications:**

- Examine relevant file hashes.
- Review suspicious domains.
- Investigate suspicious IP addresses.
- Collect additional context for investigation.

Public indicators must be handled carefully. Sensitive internal information, private files, and confidential data must not be uploaded to public analysis services.

## 4. Documentation and Portfolio Technologies

### 4.1 GitHub

**Category:** Version Control and Project Documentation Platform

**Purpose:** Publish the project and organize technical deliverables.

**Practical applications:**

- Maintain Markdown documentation.
- Organize incident investigation cases.
- Publish SPL detection queries.
- Upload relevant scripts and configuration examples.
- Store appropriately sanitized evidence.
- Present the final project to recruiters and technical interviewers.

### 4.2 Markdown

**Category:** Technical Documentation Format

**Purpose:** Create structured project documentation.

Markdown is used for:

- Project overview.
- Technical objectives.
- Architecture documentation.
- Incident investigation reports.
- Response playbooks.
- Lessons learned.
- Final project reporting.

## 5. Technology-to-Workflow Mapping

| Project Activity | Primary Technology |
|---|---|
| Endpoint monitoring | Windows 11, Sysmon |
| Security event collection | Windows Event Logs, Sysmon |
| Centralized event analysis | Splunk Enterprise |
| Detection engineering | Splunk SPL |
| Process investigation | Sysmon, Windows Event Viewer |
| Authentication investigation | Windows Security Logs |
| Network investigation | Sysmon |
| Threat classification | MITRE ATT&CK |
| IOC investigation | VirusTotal, relevant local evidence |
| Administrative remediation | Windows and PowerShell |
| Project documentation | Markdown |
| Portfolio publication | GitHub |

## 6. Technology Validation Requirements

Before relying on a tool during an incident investigation, the following checks must be completed:

- Confirm the tool is installed or available.
- Verify that the relevant service or application is operational.
- Confirm that the required logs or telemetry are available.
- Validate the expected event fields.
- Confirm that the tool supports the intended investigation activity.
- Record relevant configuration details.
- Capture actual screenshots when appropriate.

## 7. Technology Limitations

The project recognizes the following limitations:

- Sysmon visibility depends on its configuration.
- Windows Security Event availability depends on auditing policies.
- Splunk detection accuracy depends on event quality and field extraction.
- Network visibility is limited to available telemetry.
- MITRE ATT&CK mapping requires investigation context.
- Public threat intelligence results may be incomplete or outdated.
- Optional Kali Linux testing is not necessary for every incident scenario.

## 8. Reference Documentation

Official technical references:

1. Splunk Documentation – https://docs.splunk.com/
2. Microsoft Sysmon – https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
3. Microsoft Windows Event Logging – https://learn.microsoft.com/en-us/windows/win32/eventlog/event-logging
4. MITRE ATT&CK – https://attack.mitre.org/
5. Kali Linux Documentation – https://www.kali.org/docs/
6. VirusTotal – https://docs.virustotal.com/
7. GitHub Documentation – https://docs.github.com/

## 9. Conclusion

The technologies used in this project collectively support the practical implementation of a controlled Security Incident Response Lab.

Their integration provides a foundation for endpoint monitoring, security event analysis, incident investigation, detection development, threat classification, remediation, and professional incident documentation.

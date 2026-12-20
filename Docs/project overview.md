# Security Incident Response Lab

## 1. Project Overview

The **Security Incident Response Lab** is a hands-on cybersecurity project designed to demonstrate the practical implementation of Security Operations Center (SOC) incident detection, investigation, containment, eradication, recovery, and post-incident analysis.

The project focuses on building and documenting a controlled Windows-based security monitoring environment using Splunk Enterprise, Sysmon, Windows Security Event Logs, and Kali Linux for selected testing activities.

The primary objective is to simulate security-related activities, collect endpoint telemetry, identify suspicious behaviour, investigate potential security incidents, and apply structured incident response procedures.

This project follows a practical Security Incident Response approach aligned with established incident handling principles and relevant MITRE ATT&CK techniques.

## 2. Project Objectives

The main objectives of this project are:

- Establish a controlled security monitoring and incident response environment.
- Configure endpoint telemetry collection using Sysmon and Windows Security Event Logs.
- Integrate collected security events into Splunk Enterprise.
- Identify suspicious activities through SIEM searches and detection logic.
- Simulate controlled security incidents for investigation.
- Analyze process execution, authentication activities, privilege changes, and network connections.
- Investigate security alerts using event correlation and endpoint telemetry.
- Identify relevant Indicators of Compromise (IOCs).
- Map observed behaviours to the MITRE ATT&CK framework.
- Apply appropriate incident containment and remediation procedures.
- Validate system recovery and security monitoring.
- Prepare structured incident investigation reports and response playbooks.

## 3. Project Scope

The project covers the following major security operations activities:

### 3.1 Security Monitoring

- Collect Windows endpoint security events.
- Monitor Sysmon-generated telemetry.
- Analyze security events through Splunk.
- Identify unusual authentication and process activities.
- Review endpoint and network-related events.

### 3.2 Incident Detection

- Develop custom Splunk Search Processing Language (SPL) queries.
- Identify suspicious patterns in collected logs.
- Investigate repeated authentication failures.
- Detect unusual PowerShell execution.
- Examine suspicious process creation.
- Monitor account and privilege-related changes.
- Investigate unusual network connections.

### 3.3 Incident Investigation

- Analyze relevant Windows and Sysmon event records.
- Correlate events across available log sources.
- Examine process relationships and command-line information.
- Identify affected accounts and endpoints.
- Establish investigation timelines.
- Document relevant IOCs and investigation findings.

### 3.4 Incident Response

- Classify incidents according to severity.
- Assess potential security impact.
- Develop containment strategies.
- Perform controlled remediation activities.
- Validate endpoint recovery.
- Monitor for recurring suspicious activity.

### 3.5 Reporting and Documentation

- Maintain structured incident investigation records.
- Document detection queries and their results.
- Prepare incident response playbooks.
- Maintain investigation timelines and evidence references.
- Record lessons learned and preventive recommendations.

## 4. Lab Environment

The project uses a controlled laboratory environment consisting of the following components:

| Component | Purpose |
|---|---|
| Windows 11 | Primary endpoint for security event generation and investigation |
| Splunk Enterprise | SIEM platform for log analysis and security monitoring |
| Sysmon | Endpoint telemetry collection |
| Windows Event Viewer | Inspection of Windows Security and system events |
| Kali Linux | Optional controlled security testing |
| MITRE ATT&CK | Threat behaviour classification and technique mapping |
| GitHub | Project documentation and portfolio publication |

The Windows endpoint acts as the primary monitored system. Sysmon and Windows logging provide security telemetry, which is collected and analyzed through Splunk.

All testing activities are restricted to the authorized laboratory environment.

## 5. Incident Scenarios

The project investigates five controlled security incident scenarios:

| Case ID | Incident Scenario | Investigation Focus |
|---|---|---|
| IR-001 | Brute Force Authentication Attempt | Repeated failed authentication events |
| IR-002 | Suspicious PowerShell Execution | Unusual command execution and process relationships |
| IR-003 | Suspicious Process Execution | Unexpected process creation and execution patterns |
| IR-004 | Unauthorized Privilege Changes | Account and group membership modifications |
| IR-005 | Suspicious Network Connection | Unexpected endpoint network communication |

Each scenario will follow a structured process involving simulation, detection, investigation, classification, containment, remediation, recovery, and reporting.

The scenarios will be executed using controlled activities and non-destructive testing methods.

## 6. Incident Response Methodology

The project follows a structured incident response lifecycle:

1. **Preparation:** Establish the monitoring environment, logging capabilities, response procedures, and investigation resources.
2. **Detection and Analysis:** Identify suspicious activities, analyze SIEM alerts, and determine whether an incident has occurred.
3. **Containment:** Apply appropriate measures to limit the scope and impact of a confirmed incident.
4. **Eradication:** Remove the identified cause or threat and address the underlying security weakness.
5. **Recovery:** Restore affected systems and validate that normal operations and security monitoring are functioning.
6. **Post-Incident Activity:** Document findings, identify lessons learned, and recommend preventive improvements.

## 7. Expected Project Deliverables

The project will produce the following deliverables:

- Documented laboratory architecture.
- Windows and Sysmon event collection configuration.
- Splunk SIEM monitoring and detection queries.
- Five controlled incident simulation scenarios.
- Five structured incident investigation cases.
- Incident severity classification framework.
- IOC identification and investigation records.
- MITRE ATT&CK technique mapping.
- Incident containment and remediation procedures.
- Incident response playbooks.
- Investigation timelines.
- Actual laboratory screenshots and supporting evidence.
- Final incident response project report.

## 8. Practical Implementation and Evidence

The project is designed to demonstrate practical implementation rather than relying exclusively on theoretical documentation.

Evidence will be collected from the local laboratory environment during the relevant implementation phases.

The evidence collection process will include:

- Splunk search results showing collected Windows and Sysmon events.
- Windows Event Viewer records showing relevant security activities.
- Sysmon service and configuration verification.
- Actual incident simulation activities.
- SPL detection queries and corresponding search results.
- Investigation records and event correlation.
- Containment and recovery validation.
- Supporting incident investigation documentation.

Screenshots and test results will be added to the repository as the corresponding activities are completed.

Generated architecture diagrams and workflow illustrations will be distinguished from actual experimental evidence.

## 9. Project Outcome

The intended outcome is a documented and validated Security Incident Response Lab demonstrating practical SOC Analyst responsibilities throughout the incident handling process.

The project will provide hands-on exposure to SIEM monitoring, endpoint telemetry analysis, threat investigation, incident classification, detection engineering, containment, remediation, recovery, and security reporting.

It will also serve as a practical cybersecurity portfolio project demonstrating the application of incident response methodologies in a controlled laboratory environment.

---

**Project Category:** Cybersecurity / Security Operations

**Project Focus:** Security Incident Detection, Investigation and Response

**Primary SIEM:** Splunk Enterprise

**Endpoint Monitoring:** Sysmon and Windows Security Event Logs

**Threat Classification:** MITRE ATT&CK

**Documentation Platform:** GitHub

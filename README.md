# Security-Incident-Response-lab

## 1. Project Overview

The **Security Incident Response Lab** is a practical, Windows-based Security Operations Center (SOC) project designed to demonstrate the identification, detection, investigation, analysis, and response to common cybersecurity incidents.

The lab integrates **Splunk Enterprise, Sysmon, Windows Security Event Logs, Windows Event Viewer, and MITRE ATT&CK** to simulate controlled security events, collect endpoint telemetry, develop detection queries, and perform structured incident investigations.

It follows a practical incident response approach covering preparation, detection, analysis, containment, eradication, recovery, and post-incident reporting.

The project demonstrates how a SOC Analyst can investigate suspicious activities, analyze security events, identify indicators of compromise (IOCs), assess incident severity, and document appropriate response actions.

## 2. Project Objectives

- Build a practical Windows-based SOC monitoring and incident response environment.
- Collect and analyze endpoint telemetry using Sysmon and Windows Event Logs.
- Monitor security events through Splunk Enterprise.
- Develop SPL-based detection queries for common security incidents.
- Simulate controlled security scenarios and investigate their resulting telemetry.
- Map observed behaviors to the MITRE ATT&CK framework.
- Apply structured incident triage, severity assessment, and response procedures.
- Maintain investigation documentation and supporting evidence.

## 3. Lab Architecture

The project uses the following environment:

| Component | Purpose |
|---|---|
| Windows 11 | Monitored endpoint |
| Splunk Enterprise | SIEM monitoring and log analysis |
| Sysmon | Endpoint telemetry collection |
| Windows Event Viewer | Native security event inspection |
| PowerShell | Controlled activity and administrative investigation |
| Kali Linux | Optional authorized lab testing |
| MITRE ATT&CK | Adversary behavior classification |
| GitHub | Documentation and project evidence |

### Architecture Workflow

1. Controlled security activities are performed in the lab.
2. Windows generates relevant security events.
3. Sysmon collects configured endpoint telemetry.
4. Logs are forwarded to Splunk.
5. Splunk searches identify potentially suspicious activities.
6. Investigation procedures validate and analyze alerts.
7. Response playbooks guide containment, recovery, and documentation.

## 4. Incident Scenarios

The lab covers five controlled incident scenarios:

| ID | Incident Scenario | Investigation Focus |
|---|---|---|
| IR-001 | Brute Force Authentication Attempt | Failed logons and authentication patterns |
| IR-002 | Suspicious PowerShell Execution | Command-line activity and script execution |
| IR-003 | Suspicious Process Execution | Process creation and parent-child relationships |
| IR-004 | Unauthorized Privilege Changes | Account and security group modifications |
| IR-005 | Suspicious Network Connection | Endpoint network connections and related processes |

All simulations are intended for an authorized lab environment and use controlled, non-destructive activities.

## 5. Detection and Investigation

The project includes dedicated Splunk Processing Language (SPL) detection files for:

- Authentication-related suspicious activity.
- Suspicious PowerShell execution.
- Unusual process execution.
- Unauthorized privilege changes.
- Suspicious network connections.

Each investigation case documents:

- Incident overview and objectives.
- Initial alert triage.
- Relevant Windows and Sysmon event identifiers.
- Splunk investigation queries.
- Investigation methodology.
- MITRE ATT&CK mapping.
- Potential indicators of compromise.
- Severity assessment.
- Evidence documentation.
- Recommended response actions.
- Investigation conclusions and lessons learned.

**Note:** SPL searches are starting templates. Index names, sourcetypes, and field names must be validated against the actual Splunk environment before relying on detection results.

## 6. Repository Structure

```text
Security-Incident-Response-Lab/
│
├── README.md
│
├── docs/
│   ├── project-overview.md
│   ├── objectives.md
│   ├── lab-architecture.md
│   ├── incident-response-framework.md
│   ├── incident-severity-matrix.md
│   ├── incident-response-lifecycle.md
│   ├── tools-and-technologies.md
│   └── lessons-learned.md
│
├── setup/
│   ├── environment-setup.md
│   ├── sysmon-configuration.md
│   ├── splunk-configuration.md
│   └── log-collection.md
│
├── simulation/
│   ├── brute-force/
│   ├── suspicious-powershell/
│   ├── suspicious-process/
│   ├── privilege-changes/
│   └── network-connection/
│
├── detection/
│   ├── authentication-detection.spl
│   ├── powershell-detection.spl
│   ├── process-detection.spl
│   ├── privilege-detection.spl
│   └── network-detection.spl
│
├── investigation/
│   ├── case-01-brute-force.md
│   ├── case-02-powershell.md
│   ├── case-03-process-execution.md
│   ├── case-04-privilege-changes.md
│   └── case-05-network-connection.md
│
├── response-playbooks/
│   ├── authentication-incident.md
│   ├── powershell-incident.md
│   ├── endpoint-incident.md
│   ├── privilege-incident.md
│   └── network-incident.md
│
├── evidence/
│   ├── screenshots/
│   ├── event-logs/
│   ├── investigation-timelines/
│   └── detection-results/
│
└── reports/
    ├── incident-reports/
    ├── incident-summary.md
    └── final-project-report.md
```

## 7. Incident Response Lifecycle

The lab follows a structured incident response lifecycle:

1. **Preparation:** Configure the monitoring environment and establish response procedures.
2. **Detection:** Identify potentially suspicious events through endpoint telemetry and SIEM searches.
3. **Analysis:** Validate alerts, correlate events, and assess potential impact.
4. **Containment:** Recommend appropriate actions to limit incident impact, subject to authorization.
5. **Eradication:** Address confirmed causes and remove unauthorized changes where appropriate.
6. **Recovery:** Restore normal operations and verify endpoint security.
7. **Post-Incident Review:** Document findings, lessons learned, and detection improvements.

## 8. Evidence and Documentation

The repository maintains supporting project evidence, including:

- Windows Event Viewer screenshots.
- Splunk search and detection screenshots.
- Sysmon event evidence.
- Controlled simulation screenshots.
- Investigation timelines.
- Incident analysis documentation.
- Detection results and incident reports.

Evidence should represent actual lab activity. Illustrative diagrams or generated visuals must not be presented as genuine system screenshots or validated detection results.

## 9. Tools and Technologies

- Splunk Enterprise
- Sysmon
- Windows 11
- Windows Event Viewer
- PowerShell
- Kali Linux
- MITRE ATT&CK
- GitHub

## 10. Project Status

The following project components have been documented and uploaded:

- [x] Project documentation
- [x] Lab environment setup documentation
- [x] Controlled incident simulation documentation
- [x] Splunk detection query files
- [x] Incident investigation case documentation
- [ ] Incident response playbooks
- [ ] Evidence organization and final validation
- [ ] Final incident reports and project report

## 11. Learning Outcomes

This project provides practical exposure to:

- SIEM monitoring and log analysis.
- Windows endpoint security monitoring.
- Sysmon telemetry investigation.
- Security event correlation.
- SPL detection query development.
- Incident triage and severity classification.
- MITRE ATT&CK mapping.
- IOC identification and documentation.
- Incident response procedures.
- SOC investigation and reporting workflows.

## 12. Disclaimer

This project is developed strictly for educational purposes and authorized cybersecurity lab activities.

All simulations should be conducted in controlled environments. Any containment, account modification, network blocking, or system recovery action must be properly authorized and assessed before execution.

The documented detection queries and investigation procedures are intended as practical learning material and should be validated against the actual environment before operational use.

---

**Project:** Security Incident Response Lab  
**Focus:** SOC Operations | SIEM Monitoring | Threat Detection | Incident Investigation | Incident Response  
**Primary SIEM:** Splunk Enterprise  
**Endpoint Monitoring:** Sysmon and Windows Security Logs  
**Framework:** MITRE ATT&CK

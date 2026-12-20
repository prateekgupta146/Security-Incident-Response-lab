# Project Objectives – Security Incident Response Lab

## 1. Introduction

The Security Incident Response Lab is designed to develop and demonstrate practical skills in security monitoring, incident detection, investigation, containment, eradication, recovery, and post-incident reporting.

The project aims to establish a controlled security environment where different security-related activities can be generated, monitored, investigated, and addressed using industry-relevant cybersecurity tools and methodologies.

## 2. Primary Objectives

### 2.1 Establish a Security Monitoring Environment

- Configure a Windows-based endpoint monitoring environment.
- Establish Sysmon for collecting detailed endpoint telemetry.
- Enable and inspect relevant Windows Security Event Logs.
- Integrate endpoint telemetry with Splunk Enterprise.
- Validate the availability and quality of collected security events.

### 2.2 Develop Security Incident Detection Capabilities

- Identify suspicious authentication patterns.
- Detect unusual process execution activities.
- Investigate potentially suspicious PowerShell execution.
- Monitor account and privilege-related changes.
- Identify unusual network connection patterns.
- Develop custom SPL queries to identify potentially malicious activities.

### 2.3 Perform Security Incident Investigations

- Investigate security alerts generated from monitored endpoint activities.
- Analyze relevant Windows Security and Sysmon event records.
- Correlate related events across available log sources.
- Examine process execution information and parent-child relationships.
- Identify potentially affected users, accounts, and endpoints.
- Establish incident timelines.
- Document findings and relevant Indicators of Compromise.

### 2.4 Apply Incident Classification and Prioritization

- Establish an incident severity classification methodology.
- Evaluate potential confidentiality, integrity, and availability impacts.
- Assess the scope of affected systems and accounts.
- Prioritize incidents based on potential risk and operational impact.
- Document incident escalation and response priorities.

### 2.5 Implement Incident Containment

- Identify appropriate containment actions based on incident characteristics.
- Restrict potentially compromised accounts where justified.
- Isolate affected laboratory endpoints when required.
- Restrict suspicious network communication in the controlled environment.
- Validate that containment actions limit further suspicious activity.
- Maintain investigation evidence throughout the response process.

### 2.6 Perform Eradication and Remediation

- Identify the underlying cause of each investigated incident.
- Remove simulated threats or unauthorized configurations.
- Address identified endpoint security weaknesses.
- Review affected accounts and system configurations.
- Apply appropriate security hardening measures.
- Verify that identified issues have been resolved.

### 2.7 Validate Recovery and Monitoring

- Restore affected laboratory systems to a secure operational state.
- Verify normal system and account functionality.
- Confirm that Windows and Sysmon logging continue to operate.
- Validate Splunk event ingestion after recovery.
- Monitor for recurring suspicious behaviour.
- Document recovery validation results.

### 2.8 Develop Incident Response Documentation

- Prepare structured incident investigation reports.
- Document detection logic and investigation methodology.
- Develop incident-specific response playbooks.
- Maintain relevant IOC records.
- Document incident timelines and response actions.
- Prepare post-incident analysis and lessons learned.

## 3. Technical Learning Objectives

The project aims to demonstrate practical familiarity with the following technical areas:

| Technical Area | Learning Objective |
|---|---|
| SIEM Monitoring | Analyze endpoint telemetry using Splunk |
| Windows Security | Understand Windows security auditing and event logs |
| Sysmon | Examine detailed endpoint activity |
| SPL | Develop security detection and investigation queries |
| Threat Detection | Identify suspicious behaviour and event patterns |
| Event Correlation | Connect related activities across multiple events |
| IOC Analysis | Identify and document relevant indicators |
| MITRE ATT&CK | Classify observed threat behaviours |
| Incident Response | Apply structured incident handling procedures |
| Security Reporting | Communicate investigation findings professionally |

## 4. Incident-Specific Objectives

The following objectives will be addressed through the five incident scenarios.

| Incident | Primary Technical Objective |
|---|---|
| IR-001: Brute Force Authentication | Investigate repeated authentication failures and assess potential account compromise |
| IR-002: Suspicious PowerShell Execution | Analyze command-line activity and identify suspicious execution patterns |
| IR-003: Suspicious Process Execution | Investigate unexpected process creation and execution relationships |
| IR-004: Unauthorized Privilege Changes | Analyze account and group modifications and assess privilege-related risks |
| IR-005: Suspicious Network Connection | Examine endpoint network telemetry and identify unexpected communication |

## 5. Project Success Criteria

The project will be considered successfully completed when the following criteria are satisfied:

- The endpoint monitoring environment is operational.
- Relevant Windows and Sysmon logs are successfully ingested into Splunk.
- Five controlled incident scenarios have been executed.
- Detection queries have been developed and validated against actual collected events.
- Incident investigation records have been completed.
- Relevant IOCs and MITRE ATT&CK mappings have been documented.
- Appropriate containment and remediation actions have been performed and verified.
- Recovery and monitoring validation have been completed.
- Incident response playbooks have been prepared.
- Actual implementation evidence has been collected.
- The final project documentation has been published on GitHub.

## 6. Expected Professional Outcomes

Completion of this project is intended to demonstrate practical understanding of:

- Security Operations Center workflows.
- Security event monitoring and analysis.
- Incident detection and investigation.
- Endpoint security monitoring.
- SIEM-based threat detection.
- Incident response coordination.
- Security remediation and recovery.
- Technical documentation and reporting.

The project is intended to strengthen practical capabilities relevant to entry-level SOC Analyst and Security Operations roles.

# Incident Response Framework – Security Incident Response Lab

## 1. Introduction

The incident response framework defines the structured approach used to identify, investigate, contain, eradicate, and recover from security incidents within the Security Incident Response Lab.

The framework establishes consistent investigation procedures, response responsibilities, escalation criteria, evidence handling requirements, and documentation practices.

It is designed to support practical SOC Analyst activities using endpoint telemetry, SIEM monitoring, Windows security events, and structured incident investigation techniques.

The methodology is informed by the NIST Computer Security Incident Handling Guide and the NIST Cybersecurity Framework incident response concepts.

## 2. Framework Objectives

The primary objectives are:

- Establish a consistent incident handling methodology.
- Reduce the time required to identify and investigate suspicious activities.
- Support accurate incident classification and prioritization.
- Preserve relevant investigation evidence.
- Minimize the impact of confirmed security incidents.
- Apply appropriate containment and remediation measures.
- Validate recovery and continued security monitoring.
- Improve future security operations through post-incident analysis.

## 3. Incident Response Stages

### 3.1 Preparation

Preparation establishes the technical and procedural foundation required for incident handling.

Activities include:

- Configure Windows endpoint security monitoring.
- Verify Sysmon installation and service availability.
- Configure Splunk event collection.
- Validate Windows Security Event Log availability.
- Establish incident severity criteria.
- Prepare investigation templates.
- Identify available response and remediation procedures.
- Establish an evidence documentation process.

**Expected output:** A functioning monitoring environment and documented response procedures.

### 3.2 Detection and Analysis

This stage focuses on identifying potentially suspicious activities and determining whether they represent genuine security incidents.

Activities include:

- Monitor Windows and Sysmon telemetry.
- Execute custom Splunk detection queries.
- Review generated alerts and suspicious event patterns.
- Examine relevant event IDs and associated fields.
- Correlate related events.
- Identify potentially affected systems and accounts.
- Establish an initial incident timeline.
- Assess whether additional investigation is required.

**Expected output:** A documented and analyzed security alert or confirmed incident.

### 3.3 Containment

Containment aims to prevent an identified incident from spreading or causing additional damage.

Activities may include:

- Restrict affected user accounts.
- Isolate affected laboratory endpoints when necessary.
- Block or restrict suspicious network communication.
- Terminate confirmed malicious processes when appropriate.
- Preserve relevant logs and investigation evidence.
- Monitor for additional suspicious activities.

Containment actions will be selected according to the nature and severity of the incident.

**Expected output:** A documented containment action and verification result.

### 3.4 Eradication

Eradication focuses on removing the identified threat or underlying cause.

Activities include:

- Identify the root cause of the incident.
- Remove simulated malicious artifacts.
- Correct unauthorized system or account configurations.
- Address identified security weaknesses.
- Review suspicious persistence-related changes where applicable.
- Apply appropriate security hardening measures.

**Expected output:** The identified threat or underlying security issue has been addressed and verified.

### 3.5 Recovery

Recovery focuses on returning affected laboratory systems to a secure operational state.

Activities include:

- Restore affected endpoint functionality.
- Validate account and system configurations.
- Confirm that required security services are operational.
- Verify Sysmon event generation.
- Confirm continued Splunk event ingestion.
- Monitor for recurring suspicious activities.
- Record recovery validation results.

**Expected output:** A verified operational endpoint with functioning security monitoring.

### 3.6 Post-Incident Activity

Post-incident activities identify opportunities to improve detection, response, and security controls.

Activities include:

- Review the incident investigation timeline.
- Evaluate the effectiveness of detection logic.
- Assess containment and remediation effectiveness.
- Document the root cause and incident impact.
- Record lessons learned.
- Recommend preventive controls.
- Update relevant incident response playbooks.
- Identify opportunities to improve SIEM monitoring.

**Expected output:** A completed incident report and documented improvement recommendations.

## 4. Incident Handling Workflow

The following workflow will be applied to every incident scenario:

```text
Security Event Generated
          |
          v
Event Collection and Monitoring
          |
          v
Suspicious Activity Identified
          |
          v
Initial Alert Investigation
          |
          v
Is It a Security Incident?
          |
      +---+---+
      |       |
     No      Yes
      |       |
      v       v
Document   Classify Incident
False      and Assess Impact
Positive       |
               v
          Containment
               |
               v
          Eradication
               |
               v
            Recovery
               |
               v
       Recovery Validation
               |
               v
       Post-Incident Review
               |
               v
       Incident Closure
```

## 5. Incident Investigation Methodology

Each incident investigation will follow a consistent analytical process.

### Step 1: Alert Identification

- Identify the detection rule or suspicious event.
- Record the detection timestamp.
- Identify the affected endpoint.
- Record the relevant account or process information.

### Step 2: Initial Validation

- Verify whether the alert is supported by actual event records.
- Examine the event source and event fields.
- Identify whether the activity may be legitimate.
- Check for related security events.

### Step 3: Evidence Collection

- Collect relevant Windows Security Event Logs.
- Examine Sysmon telemetry.
- Record relevant process and network information.
- Preserve relevant event timestamps.
- Document investigation references.

### Step 4: Event Correlation

- Identify related activities.
- Correlate events by host, user, process, and time.
- Examine parent-child process relationships when applicable.
- Establish a chronological event timeline.

### Step 5: Impact Assessment

- Identify affected endpoints and accounts.
- Assess possible confidentiality, integrity, and availability impacts.
- Determine the incident's scope.
- Assign an appropriate severity level.

### Step 6: Response Execution

- Apply appropriate containment measures.
- Remove the identified threat or correct the underlying issue.
- Validate recovery.
- Continue monitoring for suspicious activity.

### Step 7: Documentation

- Record the investigation findings.
- Document identified IOCs.
- Record response actions.
- Document validation results.
- Prepare the final incident report.

## 6. Evidence Handling Principles

Investigation evidence must be handled carefully to maintain its integrity and usefulness.

The following principles will be applied:

- Preserve original event records whenever possible.
- Record the source of each collected artifact.
- Maintain timestamps and relevant event metadata.
- Avoid unnecessary modification of collected evidence.
- Record actions performed during investigation and response.
- Protect sensitive information before publishing evidence.
- Distinguish confirmed observations from analytical assumptions.
- Maintain consistent evidence references in incident reports.

Where appropriate, file hashes may be recorded for exported evidence files to help verify their integrity.

## 7. Incident Response Roles

For this individual laboratory project, the SOC Analyst role will be performed by the project operator.

| Role | Responsibility |
|---|---|
| SOC Analyst | Monitor events, investigate alerts and document findings |
| Incident Responder | Execute appropriate containment and remediation procedures |
| System Administrator | Validate endpoint configurations and recovery |
| Threat Analyst | Examine IOCs and map observed behaviour to MITRE ATT&CK |

These are functional responsibilities within the lab, not claims of a multi-person operational SOC team.

## 8. Incident Closure Criteria

An incident can be marked closed after the following conditions have been evaluated:

- Investigation has been completed.
- Relevant evidence has been documented.
- Incident classification has been recorded.
- Necessary containment actions have been performed.
- Eradication or remediation has been verified.
- Recovery has been validated.
- Security monitoring is functioning.
- The final incident report has been completed.
- Lessons learned and improvement recommendations have been recorded.

## 9. Reference Standards

The project uses the following established cybersecurity references:

1. NIST SP 800-61 Rev. 2 – Computer Security Incident Handling Guide.
2. NIST Cybersecurity Framework 2.0.
3. MITRE ATT&CK – Adversarial Tactics, Techniques, and Common Knowledge.
4. Microsoft Sysmon documentation.
5. Splunk Enterprise Search and Reporting documentation.

The framework is adapted for a small controlled laboratory environment rather than presented as a complete enterprise incident response program.

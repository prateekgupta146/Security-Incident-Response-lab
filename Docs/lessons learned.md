# Lessons Learned – Security Incident Response Lab

## 1. Introduction

Lessons learned are an important part of the security incident response process.

The purpose of this document is to establish a structured method for reviewing completed incident investigations, evaluating response effectiveness, identifying weaknesses, and recommending improvements.

Within the Security Incident Response Lab, lessons learned will be documented after investigating each simulated security incident.

The review process will focus on improving security monitoring, detection accuracy, investigation efficiency, incident handling procedures, and endpoint protection.

## 2. Objectives of Post-Incident Review

The lessons-learned process aims to:

- Evaluate the effectiveness of security incident detection.
- Identify gaps in endpoint logging and monitoring.
- Review the accuracy of Splunk detection queries.
- Identify challenges encountered during investigations.
- Evaluate the effectiveness of containment procedures.
- Review eradication and recovery activities.
- Improve incident response documentation.
- Develop recommendations for strengthening security controls.

## 3. Key Areas of Evaluation

### 3.1 Detection Effectiveness

Evaluate whether the suspicious activity was successfully identified.

Review questions:

- Was the relevant security event collected?
- Did Splunk successfully ingest the event?
- Did the detection query identify the activity?
- Were the required event fields available?
- Were there any false positives?
- Could detection logic be improved?

**Potential improvement areas:**

- Improve event collection coverage.
- Refine SPL detection conditions.
- Add relevant event correlation.
- Improve monitoring visibility.
- Review detection thresholds.

### 3.2 Investigation Effectiveness

Evaluate the quality and completeness of the investigation.

Review questions:

- Were relevant events identified?
- Was sufficient endpoint telemetry available?
- Were related events correlated?
- Was the incident timeline established?
- Were relevant indicators documented?
- Was the incident classification supported by evidence?

**Potential improvement areas:**

- Improve event correlation methods.
- Maintain structured investigation notes.
- Improve IOC documentation.
- Refine investigation queries.
- Record evidence sources consistently.

### 3.3 Incident Classification

Evaluate whether the incident was appropriately classified.

Review questions:

- Was the severity level appropriate?
- Was the potential impact evaluated?
- Was the scope correctly identified?
- Was the threat confidence assessed?
- Did the severity change after additional investigation?

**Potential improvement areas:**

- Improve severity assessment consistency.
- Document classification decisions.
- Include supporting evidence for severity changes.
- Refine investigation prioritization.

### 3.4 Containment Effectiveness

Evaluate whether the applied containment action was appropriate and effective.

Review questions:

- Was the containment action necessary?
- Was the affected resource correctly identified?
- Did the action limit further suspicious activity?
- Was investigation evidence preserved?
- Were there unintended operational consequences?

**Potential improvement areas:**

- Improve containment decision procedures.
- Validate affected account and endpoint information.
- Document response actions.
- Establish appropriate recovery prerequisites.

### 3.5 Eradication and Remediation

Evaluate whether the underlying issue was successfully addressed.

Review questions:

- Was the root cause identified?
- Was the simulated threat or unauthorized configuration removed?
- Were relevant security weaknesses addressed?
- Were remediation actions verified?

**Potential improvement areas:**

- Improve root cause analysis.
- Review account security configurations.
- Strengthen endpoint security settings.
- Validate remediation actions.

### 3.6 Recovery Effectiveness

Evaluate whether the endpoint returned to a secure operational condition.

Review questions:

- Was normal system functionality restored?
- Were required security services operational?
- Was Sysmon generating expected events?
- Was Splunk receiving endpoint telemetry?
- Did suspicious activity recur?

**Potential improvement areas:**

- Improve recovery validation.
- Verify endpoint monitoring after remediation.
- Continue monitoring following recovery.
- Maintain recovery evidence.

## 4. Incident-Specific Lessons Learned

The following sections will be completed using actual investigation findings.

### 4.1 IR-001 – Brute Force Authentication Attempt

**Investigation focus:**

- Repeated failed authentication events.
- Authentication event correlation.
- Targeted account identification.
- Assessment of possible successful unauthorized access.

**Review questions:**

- Were authentication failures successfully detected?
- Was the affected account identified?
- Was the source information available?
- Could the detection query be improved?
- Were additional authentication controls required?

**Lessons learned:** To be completed after practical investigation.

**Recommended improvements:** To be determined from actual findings.

### 4.2 IR-002 – Suspicious PowerShell Execution

**Investigation focus:**

- Process creation telemetry.
- Command-line analysis.
- Parent-child process relationships.
- Identification of unusual execution behaviour.

**Review questions:**

- Was the relevant process recorded?
- Was command-line information available?
- Could the execution context be established?
- Was the activity legitimate or suspicious?
- Could detection coverage be improved?

**Lessons learned:** To be completed after practical investigation.

**Recommended improvements:** To be determined from actual findings.

### 4.3 IR-003 – Suspicious Process Execution

**Investigation focus:**

- Unexpected process creation.
- Process execution context.
- Executable path examination.
- Process relationship analysis.

**Review questions:**

- Was the process successfully identified?
- Was the executable path available?
- Could the parent process be established?
- Were related events identified?
- Was the activity correctly classified?

**Lessons learned:** To be completed after practical investigation.

**Recommended improvements:** To be determined from actual findings.

### 4.4 IR-004 – Unauthorized Privilege Changes

**Investigation focus:**

- User account modifications.
- Group membership changes.
- Privilege-related event analysis.
- Identification of potentially unauthorized changes.

**Review questions:**

- Was the relevant account modification detected?
- Was the affected user identified?
- Could the change be linked to an administrative action?
- Was the activity authorized?
- Were appropriate remediation actions performed?

**Lessons learned:** To be completed after practical investigation.

**Recommended improvements:** To be determined from actual findings.

### 4.5 IR-005 – Suspicious Network Connection

**Investigation focus:**

- Endpoint network connection telemetry.
- Destination IP and port analysis.
- Associated process identification.
- Investigation of unexpected communication.

**Review questions:**

- Was the network event collected?
- Was the associated process identified?
- Were destination details available?
- Was the communication authorized?
- Could additional network monitoring improve detection?

**Lessons learned:** To be completed after practical investigation.

**Recommended improvements:** To be determined from actual findings.

## 5. Continuous Improvement Recommendations

The following improvement areas will be considered throughout the project.

| Area | Improvement Recommendation |
|---|---|
| Event Collection | Validate and improve Windows and Sysmon logging coverage |
| SIEM Monitoring | Refine Splunk searches and detection conditions |
| Detection Engineering | Improve detection logic and reduce unnecessary alerts |
| Investigation | Strengthen event correlation and timeline development |
| IOC Analysis | Maintain consistent indicator documentation |
| Incident Classification | Apply evidence-based severity assessment |
| Containment | Document appropriate response procedures |
| Recovery | Validate security monitoring after remediation |
| Reporting | Improve investigation clarity and evidence references |

These are improvement recommendations to evaluate, not claims that deficiencies have already been discovered.

## 6. Post-Incident Review Template

The following template will be used after each incident investigation.

| Field | Description |
|---|---|
| Incident ID | Unique incident reference |
| Incident Name | Investigated incident |
| Detection Method | How the incident was identified |
| Investigation Summary | Summary of the analysis |
| Root Cause | Identified underlying cause, if established |
| Detection Effectiveness | Evaluation of detection performance |
| Response Effectiveness | Evaluation of response actions |
| Recovery Validation | Recovery verification results |
| Challenges Identified | Actual investigation or response challenges |
| Lessons Learned | Key findings |
| Improvement Actions | Recommended security improvements |
| Review Status | Pending or completed |

## 7. Project-Level Review

After all five incident investigations are completed, a final review will assess the overall effectiveness of the Security Incident Response Lab.

The project-level review will evaluate:

- Reliability of endpoint telemetry collection.
- Effectiveness of Splunk-based detection.
- Quality of incident investigation.
- Accuracy of severity classification.
- Practical application of containment and remediation.
- Recovery validation.
- Completeness of incident documentation.
- Opportunities for future security improvements.

## 8. Final Outcome

The lessons-learned process will help identify improvements in security monitoring and incident handling throughout the project.

It will also demonstrate the importance of reviewing security incidents after resolution rather than treating incident closure as the end of the security improvement process.

The final project report will incorporate verified investigation findings, practical observations, identified limitations, and evidence-based recommendations.

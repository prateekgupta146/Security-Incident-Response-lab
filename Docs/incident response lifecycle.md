# Incident Response Lifecycle – Security Incident Response Lab

## 1. Overview

The Incident Response Lifecycle defines the sequence of activities followed when handling a potential security incident within the Security Incident Response Lab.

The lifecycle ensures that each identified security incident is handled through a structured and repeatable process.

It covers preparation, detection, analysis, containment, eradication, recovery, and post-incident review.

The lifecycle is applied to all five incident scenarios investigated in this project.

## 2. Lifecycle Stages

### Stage 1 – Preparation

Preparation establishes the monitoring environment and resources required for effective incident response.

**Activities:**

- Verify the Windows endpoint environment.
- Configure and validate Sysmon.
- Verify Windows Security Event Log availability.
- Configure Splunk event ingestion.
- Develop investigation queries.
- Establish incident severity criteria.
- Prepare evidence documentation templates.
- Define response and recovery procedures.

**Tools:**

- Windows 11
- Sysmon
- Splunk Enterprise
- Windows Event Viewer

**Expected evidence:**

- Sysmon service status.
- Windows Security Event Viewer.
- Splunk event ingestion results.
- Documented lab configuration.

### Stage 2 – Detection

Detection involves identifying potentially suspicious activities from collected endpoint telemetry.

**Activities:**

- Monitor incoming Windows and Sysmon events.
- Execute custom SPL queries.
- Identify repeated authentication failures.
- Review unusual process creation.
- Detect suspicious PowerShell activity.
- Examine privilege-related changes.
- Identify unusual network activity.

**Tools:**

- Splunk Enterprise
- SPL
- Sysmon
- Windows Security Event Logs

**Expected evidence:**

- Detection queries.
- Actual Splunk search results.
- Relevant event records.
- Detection timestamps.

### Stage 3 – Initial Analysis and Validation

This stage determines whether a detected activity represents a legitimate event, suspicious behaviour, or a security incident.

**Activities:**

- Review the original alert.
- Validate the relevant event records.
- Examine associated user and host information.
- Analyze command-line and process details.
- Correlate related events.
- Examine activity before and after the detection.
- Determine whether further investigation is required.

**Expected evidence:**

- Alert investigation notes.
- Related event records.
- Initial investigation timeline.
- Preliminary findings.

### Stage 4 – Incident Classification

The incident is classified according to its observed characteristics and potential impact.

**Activities:**

- Identify the affected endpoint.
- Identify relevant accounts and processes.
- Assess potential confidentiality, integrity, and availability impact.
- Evaluate threat confidence.
- Determine incident scope.
- Assign initial and final severity levels.
- Record investigation priority.

**Expected evidence:**

- Incident classification record.
- Severity assessment.
- Scope and impact analysis.

### Stage 5 – Containment

Containment aims to limit the potential damage caused by the incident.

**Activities may include:**

- Restricting affected accounts.
- Isolating an affected laboratory endpoint.
- Blocking suspicious communication.
- Stopping confirmed malicious processes.
- Preserving investigation evidence.
- Monitoring for additional suspicious activity.

Containment actions must be appropriate to the observed incident.

**Expected evidence:**

- Documented containment action.
- Relevant system or security event records.
- Post-containment validation.

### Stage 6 – Eradication

Eradication removes the identified threat or corrects the underlying security weakness.

**Activities:**

- Identify the root cause.
- Remove simulated malicious artifacts.
- Correct unauthorized account changes.
- Remove suspicious configurations.
- Address identified endpoint weaknesses.
- Verify that the identified issue has been resolved.

**Expected evidence:**

- Documented remediation actions.
- Before-and-after configuration observations where applicable.
- Eradication verification notes.

### Stage 7 – Recovery

Recovery returns the affected laboratory system to a secure operational condition.

**Activities:**

- Restore affected system functionality.
- Validate account configurations.
- Verify endpoint security services.
- Confirm Sysmon event generation.
- Confirm Splunk log ingestion.
- Monitor for recurring suspicious activity.
- Document recovery results.

**Expected evidence:**

- System validation records.
- Sysmon verification.
- Splunk post-recovery search results.
- Recovery checklist.

### Stage 8 – Post-Incident Review

Post-incident review evaluates the investigation and response process.

**Activities:**

- Review the complete incident timeline.
- Assess detection effectiveness.
- Evaluate response actions.
- Identify investigation gaps.
- Document the root cause.
- Record lessons learned.
- Recommend security improvements.
- Update response playbooks.

**Expected evidence:**

- Final incident report.
- Lessons-learned record.
- Security improvement recommendations.

### Stage 9 – Incident Closure

Incident closure confirms that the required investigation and response activities have been completed.

**Closure requirements:**

- Investigation findings documented.
- Relevant evidence preserved.
- Incident severity finalized.
- Containment and remediation verified where applicable.
- Recovery validated.
- Security monitoring confirmed.
- Final incident report completed.
- Lessons learned recorded.

**Expected evidence:**

- Completed incident report.
- Closure status.
- Final investigation summary.

## 3. End-to-End Incident Response Workflow

```text
              PREPARATION
                   |
                   v
                DETECTION
                   |
                   v
           INITIAL INVESTIGATION
                   |
                   v
          INCIDENT CLASSIFICATION
                   |
                   v
               CONTAINMENT
                   |
                   v
               ERADICATION
                   |
                   v
                 RECOVERY
                   |
                   v
           POST-INCIDENT REVIEW
                   |
                   v
             INCIDENT CLOSURE
```

If the initial investigation determines that an alert is benign, the activity is documented and closed as a false positive or legitimate event rather than being forced through unnecessary containment and remediation.

## 4. Incident Lifecycle Application Matrix

| Lifecycle Stage | Practical Project Activity | Evidence |
|---|---|---|
| Preparation | Configure endpoint monitoring | Configuration screenshots |
| Detection | Execute Splunk searches | Detection results |
| Initial Analysis | Examine event records | Investigation notes |
| Classification | Assign incident severity | Severity record |
| Containment | Apply controlled response | Validation evidence |
| Eradication | Correct identified issues | Remediation notes |
| Recovery | Verify endpoint operation | Recovery screenshots |
| Post-Incident Review | Analyze response effectiveness | Lessons learned |
| Closure | Finalize incident documentation | Incident report |

## 5. Incident Response Validation

The lifecycle will be validated by applying it to the five project scenarios.

For every case, the investigation record will identify:

- Which lifecycle stages were applicable.
- What actions were actually performed.
- What evidence was collected.
- What findings were established.
- Which remediation measures were applied.
- How recovery was verified.
- What improvements were identified.

Not every alert requires every response stage. The actual response will depend on whether an incident is confirmed and what the investigation establishes.

## 6. Continuous Improvement

The incident response lifecycle is intended to support continuous improvement of security operations.

The project will evaluate opportunities to improve:

- Event collection coverage.
- Detection query accuracy.
- Investigation efficiency.
- Incident classification consistency.
- Response procedures.
- Recovery validation.
- Security documentation.

The lessons identified during each investigation will be incorporated into the final project report.

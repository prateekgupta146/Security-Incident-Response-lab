# Incident Severity Matrix – Security Incident Response Lab

## 1. Introduction

Incident severity classification is an important part of security incident management.

The Security Incident Response Lab uses a structured severity matrix to evaluate identified security incidents according to their potential impact, affected assets, scope, and urgency.

The purpose of this matrix is to support consistent incident prioritization and determine the appropriate investigation and response procedures.

Severity will be assigned based on available evidence and the potential consequences of the observed activity.

## 2. Severity Classification Levels

The project uses four incident severity levels:

| Severity | Classification | Description |
|---|---|---|
| SEV-1 | Critical | Confirmed or strongly supported incident with severe operational or security impact |
| SEV-2 | High | Significant security incident requiring urgent investigation and response |
| SEV-3 | Medium | Suspicious or confirmed activity with limited or contained impact |
| SEV-4 | Low | Low-impact security event or activity requiring monitoring or routine investigation |

## 3. Severity Definitions

### 3.1 SEV-1 – Critical

A critical incident represents a serious security threat with potentially severe consequences.

Typical characteristics:

- Confirmed compromise of a critical system.
- Significant unauthorized access with substantial impact.
- Evidence of widespread malicious activity.
- Severe disruption to system availability.
- Confirmed compromise of highly privileged credentials.
- Significant compromise of sensitive information.

**Response priority:** Immediate investigation, urgent containment, and escalation.

**Example:** Confirmed compromise of a highly privileged account accompanied by unauthorized access to critical resources.

### 3.2 SEV-2 – High

A high-severity incident indicates a significant security risk requiring prompt investigation and response.

Typical characteristics:

- Strong evidence of unauthorized access.
- Suspicious privileged account modifications.
- Potential endpoint compromise.
- Multiple related suspicious activities.
- Unexpected execution of potentially harmful processes.
- Suspicious communication associated with an affected endpoint.

**Response priority:** High-priority investigation and timely containment.

**Example:** Suspicious privileged group membership modification accompanied by unusual account activity.

### 3.3 SEV-3 – Medium

A medium-severity incident represents suspicious activity or a confirmed issue with limited scope or impact.

Typical characteristics:

- Repeated failed authentication attempts.
- Unexpected process execution.
- Suspicious PowerShell activity requiring further analysis.
- Unusual endpoint network connections.
- Unauthorized configuration changes with limited impact.

**Response priority:** Investigation, validation, and appropriate remediation.

**Example:** Multiple failed authentication attempts against a local account without evidence of successful unauthorized access.

### 3.4 SEV-4 – Low

A low-severity event represents activity with limited immediate security impact.

Typical characteristics:

- Isolated failed login attempts.
- Benign but unusual system activities.
- Informational security events.
- Authorized administrative changes.
- Events that require monitoring but do not currently indicate a confirmed incident.

**Response priority:** Routine monitoring and documentation.

**Example:** An isolated failed authentication attempt followed by successful legitimate access.

## 4. Severity Assessment Criteria

Severity will be evaluated using the following criteria:

### 4.1 Impact

Assess the potential consequences for the affected system or environment.

Consider:

- Confidentiality impact.
- Integrity impact.
- Availability impact.
- Potential business or operational disruption.

### 4.2 Scope

Determine how much of the environment may be affected.

Consider:

- Number of affected endpoints.
- Number of affected user accounts.
- Number of related security events.
- Evidence of activity across multiple systems.

### 4.3 Threat Characteristics

Examine the characteristics of the observed activity.

Consider:

- Whether unauthorized access is confirmed.
- Whether suspicious processes were executed.
- Whether privileged accounts are involved.
- Whether potentially malicious network communication occurred.
- Whether multiple indicators support the same incident.

### 4.4 Urgency

Determine how quickly the incident requires attention.

Consider:

- Whether suspicious activity is ongoing.
- Whether further compromise is possible.
- Whether immediate containment is necessary.
- Whether the affected system is operationally important.

## 5. Severity Scoring Model

For consistent laboratory assessments, the following simplified scoring model can be used.

Each factor is assigned a score from 1 to 4.

| Assessment Factor | 1 | 2 | 3 | 4 |
|---|---|---|---|---|
| Impact | Minimal | Limited | Significant | Severe |
| Scope | Isolated event | One account or endpoint | Multiple related assets | Widespread |
| Threat Confidence | Unverified | Suspicious | Strong indicators | Confirmed |
| Urgency | Routine | Normal | Prompt | Immediate |

### Total Score Interpretation

| Total Score | Suggested Severity |
|---|---|
| 4–6 | SEV-4 – Low |
| 7–10 | SEV-3 – Medium |
| 11–13 | SEV-2 – High |
| 14–16 | SEV-1 – Critical |

The score is a laboratory prioritization aid, not an industry-standard universal severity calculation.

A confirmed high-impact compromise may require critical escalation regardless of the calculated score.

## 6. Incident Severity Examples

The following are illustrative initial assessments. Final severity must be determined using the actual investigation evidence.

| Incident Scenario | Possible Initial Severity | Reason |
|---|---|---|
| Isolated failed login | SEV-4 | Limited evidence of malicious activity |
| Repeated failed logins | SEV-3 | Possible brute-force activity |
| Suspicious PowerShell execution | SEV-3 | Requires command-line and process investigation |
| Unexpected privileged group modification | SEV-2 | Potential unauthorized privilege change |
| Confirmed compromise with widespread impact | SEV-1 | Severe security and operational consequences |

## 7. Incident Escalation Guidelines

| Severity | Recommended Action |
|---|---|
| SEV-1 | Immediate escalation and urgent containment |
| SEV-2 | Prompt escalation and investigation |
| SEV-3 | Prioritized investigation and monitoring |
| SEV-4 | Routine monitoring and documentation |

In the laboratory, escalation is documented as a simulated operational procedure because the project is conducted by an individual operator.

## 8. Severity Reassessment

Incident severity may change as additional evidence becomes available.

For example:

- Repeated failed login attempts may initially be classified as medium severity.
- If investigation identifies a subsequent unauthorized successful login, severity may increase.
- If the activity is confirmed to be legitimate administrative testing, severity may be reduced or the alert may be closed as a false positive.

All severity changes must be documented with the supporting investigation findings.

## 9. Incident Classification Record

The following template will be used for each investigated incident.

| Field | Description |
|---|---|
| Incident ID | Unique incident reference |
| Incident Name | Short description of the incident |
| Detection Timestamp | Time the activity was identified |
| Affected Host | Endpoint involved |
| Affected Account | Relevant account, if applicable |
| Initial Severity | Initial assigned severity |
| Final Severity | Final severity after investigation |
| Threat Confidence | Unverified, suspicious, strongly supported, or confirmed |
| Impact Assessment | Potential security consequences |
| Response Priority | Required investigation urgency |
| Analyst Findings | Summary of investigation |
| Closure Status | Open, contained, resolved, or closed |

## 10. Project Application

The severity matrix will be applied to all five incident investigation scenarios:

1. Brute Force Authentication Attempt.
2. Suspicious PowerShell Execution.
3. Suspicious Process Execution.
4. Unauthorized Privilege Changes.
5. Suspicious Network Connection.

Each case will include an initial classification, supporting evidence, final severity assessment, and response justification.

The objective is to demonstrate consistent, evidence-based incident prioritization throughout the incident response process.

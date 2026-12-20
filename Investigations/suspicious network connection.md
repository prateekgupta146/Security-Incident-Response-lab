# Case 05: Suspicious Network Connection Investigation

## 1. Case Overview

This investigation focuses on identifying and analyzing potentially suspicious network connections originating from a Windows endpoint.

Unexpected outbound communication may indicate unauthorized applications, suspicious external communication, or potentially malicious network activity.

The investigation uses Sysmon Event ID 3 and Event ID 22, together with Splunk Enterprise and Windows networking information, to examine destination addresses, ports, processes, and DNS activity.

**Case ID:** CASE-005  
**Incident Reference:** IR-005  
**Incident Category:** Network Security Monitoring  
**Investigation Type:** Endpoint Network Activity Analysis  
**Severity:** Medium (initial assessment; subject to findings)  
**SIEM:** Splunk Enterprise  
**Telemetry:** Sysmon Network and DNS Events  
**MITRE ATT&CK:** T1071 – Application Layer Protocol

## 2. Investigation Objectives

- Identify endpoint network connections.
- Examine destination IP addresses and ports.
- Identify the process responsible for communication.
- Review DNS query activity.
- Correlate network connections with process creation.
- Identify unusual communication patterns.
- Assess potential network security risks.
- Document findings and recommendations.

## 3. Alert Description

**Alert Name:** Potentially Suspicious Outbound Network Connection

**Alert Condition:** An unexpected network connection or communication pattern requiring further investigation.

Relevant events:

| Event ID | Description |
|---|---|
| Sysmon 1 | Process creation |
| Sysmon 3 | Network connection |
| Sysmon 22 | DNS query |

Sysmon Event ID 3 and Event ID 22 must be enabled in the collection configuration.

A normal connection to an unfamiliar destination does not automatically indicate malicious activity.

## 4. Initial Alert Triage

Collect the following:

| Field | Investigation Purpose |
|---|---|
| Timestamp | Establish connection time |
| Host | Identify affected endpoint |
| Process Image | Identify application responsible |
| Process ID | Correlate process activity |
| Source IP | Identify local source address |
| Destination IP | Identify remote destination |
| Destination Port | Understand service communication |
| Protocol | Identify communication protocol |
| DNS Query | Review associated hostname where available |

Initial questions:

1. Is the application expected to communicate externally?
2. Is the destination associated with an approved service?
3. Is the destination port expected?
4. Is the executable located in a standard directory?
5. Are DNS queries associated with the connection?
6. Does other suspicious endpoint activity occur nearby in time?

## 5. Splunk Investigation Queries

Validate your index, sourcetype, and field names before running these searches.

### 5.1 Identify Network Connections

```spl
index=* EventCode=3
| table _time host Image ProcessId SourceIp DestinationIp
        DestinationPort Protocol
| sort - _time
```

### 5.2 Identify Frequently Contacted Destinations

```spl
index=* EventCode=3
| stats count as Connection_Count
        values(Image) as Associated_Processes
        by DestinationIp DestinationPort
| sort - Connection_Count
```

### 5.3 Investigate Network Activity by Process

```spl
index=* EventCode=3
| stats count as Connection_Count
        values(DestinationIp) as Destination_IPs
        values(DestinationPort) as Destination_Ports
        by host Image ProcessId
| sort - Connection_Count
```

### 5.4 Review DNS Query Activity

```spl
index=* EventCode=22
| table _time host Image QueryName QueryStatus QueryResults
| sort - _time
```

### 5.5 Identify Repeated DNS Queries

```spl
index=* EventCode=22
| stats count as DNS_Query_Count
        values(Image) as Associated_Processes
        by host QueryName
| sort - DNS_Query_Count
```

### 5.6 Correlate Process Creation and Network Activity

```spl
index=* EventCode IN (1,3)
| eval Process=coalesce(Image, NewProcessName)
| stats count(eval(EventCode=1)) as Process_Creation_Events
        count(eval(EventCode=3)) as Network_Connection_Events
        values(DestinationIp) as Destination_IPs
        values(DestinationPort) as Destination_Ports
        by host Process ProcessId
| sort - Network_Connection_Events
```

This is an aggregation-based correlation search. It does not independently establish that a process creation event caused a particular network connection.

## 6. Detailed Investigation Procedure

### Step 1: Identify the Network Event

- Search Sysmon Event ID 3.
- Identify the endpoint and timestamp.
- Record destination IP and port.
- Identify the process image and process ID.

### Step 2: Investigate the Executing Process

- Review the executable name.
- Examine the executable path.
- Identify the executing user where available.
- Examine the parent process through related Event ID 1 records.

### Step 3: Examine Destination Information

- Identify the destination address.
- Review the destination port and protocol.
- Determine whether the destination is expected.
- Consult approved threat intelligence sources where available.

### Step 4: Investigate DNS Activity

- Search Sysmon Event ID 22.
- Review the queried hostname.
- Examine query results and status.
- Correlate the query with process activity and timestamps.

### Step 5: Correlate Endpoint Telemetry

- Review process creation events.
- Examine related network connections.
- Search for repeated communication patterns.
- Review other suspicious endpoint events where available.

### Step 6: Assess Network Risk

Determine whether the activity is:

- Expected application communication.
- Unusual but legitimate communication.
- Suspicious communication requiring escalation.
- Confirmed malicious communication supported by evidence.
- Inconclusive due to insufficient telemetry.

## 7. MITRE ATT&CK Mapping

| Technique | Description |
|---|---|
| T1071 | Application Layer Protocol |

Reference: https://attack.mitre.org/techniques/T1071/

This mapping is a reference for investigating potentially suspicious communication. It does not mean ordinary HTTPS or DNS activity represents command-and-control behaviour.

## 8. Potential Indicators

- Unexpected outbound connections.
- Unusual processes communicating externally.
- Repeated connections to unfamiliar destinations.
- Executables communicating from unusual directories.
- Unexpected DNS queries.
- Network activity correlated with suspicious process execution.
- Communication patterns inconsistent with expected application behaviour.

## 9. Severity Assessment

| Finding | Suggested Severity |
|---|---|
| Expected application communication | Informational |
| Unfamiliar destination requiring investigation | Medium |
| Suspicious process communicating externally | High |
| Confirmed malicious communication with supporting compromise evidence | Critical |

## 10. Investigation Evidence

| Evidence ID | Description |
|---|---|
| CASE005-01 | Sysmon Event ID 3 network connection |
| CASE005-02 | Process-to-network investigation |
| CASE005-03 | Destination IP and port analysis |
| CASE005-04 | Sysmon Event ID 22 DNS investigation |
| CASE005-05 | Splunk network correlation investigation |

Recommended location:

`evidence/investigation-timelines/CASE-005-Network-Connection/`

Capture actual events from your lab. If no relevant event is available, document the collection limitation.

## 11. Incident Investigation Report

| Field | Result |
|---|---|
| Case ID | CASE-005 |
| Affected Host | Populate from evidence |
| Process Image | Populate from evidence |
| Process ID | Populate from evidence |
| Destination IP | Populate from evidence |
| Destination Port | Populate from evidence |
| DNS Query | Populate from evidence |
| Activity Expected | Yes / No / Inconclusive |
| MITRE Technique | T1071 |
| Final Severity | To be determined |
| Investigation Status | Pending validation |

### Analyst Findings

**Observed Activity:** Describe the network connection observed.

**Evidence Analysis:** Explain the process, destination address, port, DNS activity, and correlated events.

**Risk Assessment:** Describe the potential impact.

**Investigation Conclusion:** Record the final classification.

**Recommended Actions:** Document appropriate response steps.

## 12. Recommended Response Actions

If suspicious network activity is supported by evidence:

1. Preserve the relevant Sysmon network events.
2. Identify the responsible process and user.
3. Validate the destination using approved investigation resources.
4. Review associated process and DNS telemetry.
5. Escalate confirmed suspicious activity.
6. Follow authorized network containment procedures where appropriate.
7. Preserve relevant endpoint and SIEM evidence.
8. Document the investigation and final assessment.

Do not block destinations or terminate processes solely because they are unfamiliar.

## 13. Lessons Learned

- Network telemetry supports endpoint-level investigations.
- Process-to-network correlation improves visibility.
- DNS monitoring provides additional context.
- Destination IP and port information must be evaluated carefully.
- Legitimate application communication can resemble suspicious activity.
- Multiple sources of evidence improve investigation confidence.
- Splunk helps organize and correlate endpoint network events.

## 14. Final Conclusion

This investigation demonstrates how a SOC analyst can investigate potentially suspicious network connections using Sysmon, Windows networking tools, and Splunk Enterprise.

By examining network events, destination information, process execution, and DNS activity, the analyst can identify unusual communication patterns, assess their security implications, and document evidence-based investigation outcomes.

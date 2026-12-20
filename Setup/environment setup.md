# Environment Setup – Security Incident Response Lab

## 1. Introduction

This document describes the laboratory environment established for the Security Incident Response Lab.

The environment is designed to support controlled endpoint security monitoring, security event collection, SIEM-based detection, incident investigation, and incident response exercises.

The primary monitoring environment uses Windows 11, Sysmon, and Splunk Enterprise. Kali Linux is available as an optional testing environment.

The setup focuses on establishing a functional endpoint monitoring environment and validating the availability of the required security tools before performing incident simulations.

## 2. System Environment

The project uses the following local computing environment.

| Component | Configuration |
|---|---|
| Host Operating System | Microsoft Windows 11, 64-bit |
| Virtualization Platform | Oracle VirtualBox |
| Additional Testing OS | Kali Linux |
| Endpoint Monitoring | Microsoft Sysmon |
| SIEM Platform | Splunk Enterprise |
| Log Analysis | Windows Event Viewer and Splunk Search |
| Documentation Platform | GitHub |

Actual machine specifications and software versions should be recorded from the local environment.

### 2.1 Host Machine Preparation

The Windows host is used for managing the laboratory, running the required monitoring software, accessing virtual machines, and performing incident investigation activities.

Preparation activities include:

- Verify the Windows operating system version.
- Confirm available storage space.
- Verify that required applications are installed.
- Confirm that virtualization functionality is available.
- Organize project-related files and evidence directories.
- Ensure that the laboratory environment is accessible.

### 2.2 Windows Endpoint Preparation

Windows 11 acts as the primary monitored endpoint.

The endpoint is prepared for security monitoring and controlled incident simulation.

Preparation activities include:

1. Verify that Windows is functioning normally.
2. Confirm that Windows Event Viewer is accessible.
3. Inspect the Windows Security event channel.
4. Verify that the required auditing functionality is available.
5. Confirm that Sysmon is installed.
6. Verify that endpoint telemetry is being generated.
7. Prepare the endpoint for controlled security testing.

### 2.3 Virtualization Environment

Oracle VirtualBox provides the virtualization environment for the optional Kali Linux testing system.

The virtual machine is used only for authorized laboratory activities.

Before performing testing:

- Verify that the virtual machine starts correctly.
- Confirm that the operating system is functional.
- Review the virtual networking configuration.
- Keep testing within the authorized laboratory environment.

The core monitoring and incident response activities do not require Kali Linux.

## 3. Required Software Components

### 3.1 Splunk Enterprise

Splunk Enterprise provides centralized event monitoring and investigation capabilities.

It is responsible for:

- Receiving endpoint security telemetry.
- Indexing Windows and Sysmon events.
- Searching collected event records.
- Executing SPL detection queries.
- Supporting incident investigation.

### 3.2 Sysmon

Sysmon provides detailed endpoint activity information.

The following activities are relevant to this project:

- Process creation.
- Network connections.
- Process termination.
- File creation.
- Registry modifications.
- DNS queries.

Event availability depends on the active Sysmon configuration.

### 3.3 Windows Event Viewer

Windows Event Viewer is used to inspect locally generated event records.

Important event channels include:

- Windows Logs → Security.
- Windows Logs → System.
- Applications and Services Logs → Microsoft → Windows → Sysmon → Operational.

## 4. Environment Verification

Before starting incident simulations, verify the availability of the required components.

| Verification Item | Expected Result |
|---|---|
| Windows 11 | Operating system operational |
| VirtualBox | Application accessible |
| Kali Linux | Optional VM operational |
| Sysmon | Service installed and operational |
| Sysmon Operational Log | Event channel accessible |
| Windows Security Log | Event channel accessible |
| Splunk Enterprise | Application operational |
| Splunk Search | Search interface accessible |
| Event Ingestion | Relevant endpoint events searchable |

A successful installation alone does not establish that the monitoring environment is fully functional. Event generation and ingestion must also be validated.

## 5. Local Project Directory Structure

The project files and supporting evidence should be organized locally before being uploaded to GitHub.

Suggested local structure:

```text
Security-Incident-Response-Lab/
│
├── setup/
│   ├── environment-setup.md
│   ├── sysmon-configuration.md
│   ├── splunk-configuration.md
│   └── log-collection.md
│
└── evidence/
    ├── screenshots/
    ├── event-logs/
    ├── investigation-timelines/
    └── detection-results/
```

The local evidence directory should contain screenshots and exported records collected during actual implementation.

## 6. Environment Readiness Checklist

The following checks establish whether the laboratory is ready for incident response exercises.

| Check | Validation Method |
|---|---|
| Windows endpoint readiness | Inspect system functionality |
| Sysmon readiness | Verify service and event generation |
| Windows logging readiness | Inspect Security event channel |
| Splunk readiness | Access Search and Reporting |
| Event collection readiness | Search for endpoint events |
| Storage readiness | Verify available space for project evidence |
| Testing readiness | Confirm authorized laboratory scope |

## 7. Practical Implementation Evidence

The following screenshots should be collected from the actual local machine.

| Screenshot ID | Screenshot Name | Evidence Required |
|---|---|---|
| ENV-01 | windows-system-information.png | Windows version and system information |
| ENV-02 | virtualbox-environment.png | Oracle VirtualBox interface and configured Kali VM |
| ENV-03 | sysmon-service-status.png | Sysmon service status |
| ENV-04 | windows-event-viewer.png | Windows Event Viewer with relevant event channels |
| ENV-05 | splunk-home-interface.png | Actual Splunk Enterprise interface |

Only include screenshots of components that are genuinely installed and available.

### Screenshot Capture Requirements

- Capture the actual application interface.
- Ensure important labels and status information are readable.
- Avoid displaying passwords, personal account details, or sensitive information.
- Use consistent screenshot naming.
- Do not replace actual implementation screenshots with generated mockups.

## 8. Environment Readiness Assessment

The environment will be considered ready for the next implementation stage when:

- The Windows endpoint is operational.
- Sysmon is installed and generating events.
- Windows Security logging is available.
- Splunk Enterprise is accessible.
- The configured event collection mechanism is operational.
- Relevant endpoint telemetry is searchable in Splunk.

Any configuration issue identified during verification must be resolved before beginning the incident simulation phase.

## 9. Conclusion

The environment setup establishes the technical foundation for the Security Incident Response Lab.

By validating the Windows endpoint, Sysmon, Splunk Enterprise, and supporting laboratory components, the project ensures that subsequent incident simulations and investigations can be performed using an operational monitoring environment.

The actual configuration details and supporting screenshots will serve as implementation evidence throughout the project.

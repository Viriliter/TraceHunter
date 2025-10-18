# SYSTEM DESIGN
This document describes the event architecture for ransomware detection logic, detailing the structure of events,
monitoring components, and the decision-making process for identifying potential ransomware activity.

## 1. EVENT ARCHITECTURE

This section describes the event-driven architecture that underpins ransomware detection logic. It provides a unified 
schema, event handling flow, and classification of event types to ensure consistency, extensibility, and reliable 
threat evaluation across all components.

## 1.1 Event Types:
The event system supports four primary event categories:

1. `MONITOR` – represent raw telemetry from observation components.
2. `ALERT` – represent detected threats or correlated anomalies.
3. `SYSTEM` – represent internal system state changes, operational statuses, or health indicators.
4. `USER` – represent user-initiated actions (e.g., configuration, acknowledgement, or response).

## 1.2 Event Structure:

Event consists of two main sections: Metadata and Payload. The Metadata section contains common fields that provide 
context about the event, while the Payload section contains specific details relevant to the type of event being 
reported.

Metadata Fields:
- `event_id` [string] Identifies the monitoring component generating the event.
- `event_type` [string] Type of the event (e.g., MONITOR, ALERT).
- `provider` [string] Name of the event publisher.
- `schema_version` [string] Version of the event schema.
- `timestamp` [iso-timestamp] Timestamp of when the event occurred.

Metadata Fields:
Note: Payloads vary based on the type of event.

Example Event:
```json
{
  "metadata": {
	"event_id": "xxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx",
	"event_type": ... EventType ...,
	"provider": ... ProviderName ...,
	"schema_version": "v1",
	"timestamp": "2025-10-18T11:31:51.9754898Z"
  }, 
  "payload": {
    ... specific event payload ...
  }
}
```

## 1.3 Event Providers:
Providers are components responsible for generating events. Each provider focuses on a specific aspect of system.

- FilesystemMonitor [EventType: MONITOR]
- ProcessMonitor [EventType: MONITOR]
- RegistryMonitor [EventType: MONITOR]
- NetworkMonitor [EventType: MONITOR]
- IOMonitor [EventType: MONITOR]

- DetectionEngine [EventType: SYSTEM]

- AlertHandler [EventType: ALERT]

## 1.4 Monitor Events:
The monitoring components generate events that capture various system activities relevant to ransomware detection. They 
publish primarily `MONITOR` type events. The primary monitoring components include:

- `FileSystemMonitor` Monitors file system activities.
- `ProcessMonitor` Monitors process-related activities.
- `RegistryMonitor` Monitors registry activities.
- `NetworkMonitor` Monitors network activities.
- `IOMonitor` Monitors input/output activities.

Example Monitor Event:
```json
{
  "metadata": {
	"event_id": "xxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx",
	"event_type": "MONITOR",
	"provider": ... ProviderName ...,
	"schema_version": "v1",
	"timestamp": "2025-10-18T11:31:51.9754898Z"
  }, 
  "payload": {
    "process_id": 1384,
	"thread_id": 1508,
	"subject_domain_name": "DESKTOP-XXXXXX",
	"process_name": "malware.exe",
    "process_path": "C:\malware.exe",
	"process_creation_time": "2025-10-18T11:28:50.9653716Z",
	"activity": ... Activity Name ...,
	"details": {
	  ... specific details ...
	}
  }
}
```

Each monitoring component generates events with specific `payload`, as outlined in the sections 
below.

### 1.4.1 File System Activity [ProviderName: FilesystemMonitor]
FilesystemMonitor monitors various file system activities that are commonly associated with ransomware behavior.
Following are the key activities monitored:

- `FileCreation` This activity includes file creation events
- `FileModification` This activity includes file modification events
- `FileRename/ExtensionChange` This activity includes file rename and extension change events
- `DirectoryAccess` This activity includes unique directories accessed
- `BytesWritten` This activity includes total bytes written
- `FileEntropyChange` This activity includes entropy change in files
- `ShadowCopyDeleted` This activity includes deletion of shadow copies
- `ShadowCopyCreated` This activity includes shadow copy creation attempts
- `RansomNoteCreated` This activity includes ransom-note creation

Example `FileCreation` activity provided by `FilesystemMonitor`:
```json
{
  "metadata": {
	"event_id": "56cc5f8a-1d29-4e11-b7ff-24adbe004cd1",
	"event_type": "MONITOR",
	"provider": "FilesystemMonitor",
	"schema_version": "v1",
	"timestamp": "2025-10-18T11:31:51.9754898Z"
  }, 
  "payload": {
    "process_id": 1384,
	"thread_id": 1508,
	"subject_domain_name": "DESKTOP-XXXXXX",
	"process_name": "malware.exe",
    "process_path": "C:\malware.exe",
	"process_creation_time": "2025-10-18T11:28:50.9653716Z",
	"activity": "FileCreation",
	"details": {
	  "file_path": "C:\Users\User\Documents\important_file.txt"
	  "file_size": 2048
	  "entropy": 7.5
	}
  }
}
```

#### 1.4.1.1 File Creation Rate
activity: FileCreation
details:
- `file_path` [string] Path of the created file (e.g., C:\Users\User\Documents\important_file.txt)
- `file_size` [int] Size of the created file in bytes (e.g., 2048)
- `entropy` [float] Entropy value of the created file (e.g., 7.5)

#### 1.4.1.2 File Modification Rate
activity: FileModification
details:
- `file_path` [string] Path of the modified file (e.g., C:\Users\User\Documents\important_file.txt)
- `previous_file_size` [int] Size of the file before modification in bytes (e.g., 2048)
- `new_file_size` [int] Size of the file after modification in bytes (e.g., 4096)
- `previous_entropy` [float] Entropy value before modification (e.g., 6.0)
- `new_entropy` [float] Entropy value after modification (e.g., 7.8)

#### 1.4.1.3 File Rename / Extension Change Rate
activity: FileRenameExtensionChange
details:
- `old_file_path` [string] Original path of the file (e.g., C:\Users\User\Documents\important_file.txt)
- `new_file_path` [string] New path of the file (e.g., C:\Users\User\Documents\important_file.enc)
- `file_size` [int] Size of the file in bytes (e.g., 4096)
- `entropy` [float] Entropy value of the file (e.g., 7.8)

#### 1.4.1.4 Directory Access
activity: DirectoryAccess
details:
- `directory_path` [string] Path of the accessed directory (e.g., C:\Users\User\Documents)

#### 1.4.1.5 Bytes Written
activity: BytesWritten
details:
- `total_bytes_written` [int] Total number of bytes written to files (e.g., 10485760)

#### 1.4.1.6 File Entropy Change
activity: FileEntropyChange
details:
- `file_path` [string] Path of the file (e.g., C:\Users\User\Documents\important_file.txt)
- `previous_entropy` [float] Entropy value before change (e.g., 6.0)
- `new_entropy` [float] Entropy value after change (e.g., 7.8)

#### 1.4.1.7 Shadow Copy Deleted
activity: ShadowCopyDeleted
details:
- `shadow_copy_id` [string] Identifier of the deleted shadow copy (e.g., {12345678-1234-1234-1234-1234567890ab})

#### 1.4.1.8 Shadow Copy Created
activity: ShadowCopyCreated
details:
- `shadow_copy_id` [string] Identifier of the created shadow copy (e.g., {87654321-4321-4321-4321-ba0987654321})

#### 1.4.1.9  Ransom Note Created
activity: RansomNoteCreated
details:
- `file_path` [string] Path of the created ransom note file (e.g., C:\Users\User\Desktop\README.txt)

### 1.4.2 Process Activity [ProviderName: ProcessMonitor]
This section monitors various process-related activities that may indicate ransomware behavior.

#### 1.4.2.1 Process Creation Rate
activity: ProcessCreation
details:
- `process_name` [string] Name of the created process (e.g., ransomware.exe)
- `process_id_` [int] Identifier of the created process (e.g., 4567)
- `parent_process_name` [string] Name of the parent process (e.g., explorer.exe)
- `parent_process_id_` [int] Identifier of the parent process (e.g., 1234)

#### 1.4.2.2 Parent-Child Process Relationship
activity: ParentChildProcessRelationship
details:
- `parent_process_name` [string] Name of the parent process (e.g., cmd.exe)
- `child_process_name` [string] Name of the child process (e.g., powershell.exe)
- `relationship_count` [int] Number of times this relationship has occurred (e.g., 5)

#### 1.4.2.3 Suspicious Binary Usage
activity: SuspiciousBinaryUsage
details:
- `process_name` [string] Name of the suspicious binary (e.g., certutil.exe)
- `process_id_` [int] Identifier of the process (e.g., 7890)
- `command_line` [string] Command line arguments used (e.g., certutil -decode input.txt output.exe)

#### 1.4.2.4 Obfuscated Command Line
activity: ObfuscatedCommandLine
details:
- `process_name` [string] Name of the process (e.g., powershell.exe)
- `process_id_` [int] Identifier of the process (e.g., 3456)
- `command_line` [string] Obfuscated command line arguments (e.g., powershell -EncodedCommand ...)

#### 1.4.2.5 Process Lifetime
activity: ProcessLifetime
details:
- `process_name` [string] Name of the process (e.g., malware.exe)
- `process_id_` [int] Identifier of the process (e.g., 5678)
- `lifetime_seconds` [int] Lifetime of the process in seconds (e.g., 120)

#### 1.4.2.6 Module Load Anomaly
activity: ModuleLoadAnomaly
details:
- `process_name` [string] Name of the process (e.g., svchost.exe)
- `process_id_` [int] Identifier of the process (e.g., 2345)
- `module_name` [string] Name of the loaded module (e.g., suspicious.dll)
- `module_path` [string] Path of the loaded module (e.g., C:\Windows\System32\suspicious.dll)

#### 1.4.2.7 Privilege Escalation Attempt
activity: PrivilegeEscalationAttempt
details:
- `process_name` [string] Name of the process (e.g., exploit.exe)
- `process_id_` [int] Identifier of the process (e.g., 6789)
- `escalation_method` [string] Method used for privilege escalation (e.g., token manipulation)

### 1.4.3 Registry Activity [ProviderName: RegistryMonitor]
This section monitors various registry activities that may indicate ransomware behavior.

#### 1.4.3.1 Registry Write
activity: RegistryWrite
details:
- `RegistryPath` [string] Path of the modified registry key (e.g.,KEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Run)
- `ValueName` [string] Name of the modified value (e.g., MalwareStartup)
- `ValueData` [string] Data of the modified value (e.g., C:\malware.exe)

#### 1.4.3.2 Security Feature Toggle
activity: SecurityFeatureToggle
details:
- `FeatureName` [string] Name of the security feature (e.g., Windows Defender)
- `NewState` [string] New state of the feature (e.g., Disabled)

#### 1.4.3.3 System Restore Removal
activity: SystemRestoreRemoval
details:
- `RestorePointID` [string] Identifier of the removed restore point (e.g., {abcdef12-3456-7890-abcd-ef1234567890})

### 1.4.4 Network Activity [ProviderName: NetworkMonitor]
This section monitors various network activities that may indicate ransomware behavior.

#### 1.4.4.1  Outbound Connection
activity: OutboundConnection
details:
- `destination_ip` [string] IP address of the outbound connection (e.g., 192.168.1.100)
- `destination_port` [int] Port number of the outbound connection (e.g., 443)
- `protocol` [string] Protocol used for the connection (e.g., TCP)

#### 1.4.4.2  Rare/Foreign IP Connection
activity: RareForeignIPConnection
details:
- `destination_ip` [string] IP address of the outbound connection (e.g., 203.0.113.50)
- `country` [string] Country of the destination IP (e.g., Russia)
- `connection_count` [int] Number of connections to this IP (e.g., 3)

#### 1.4.4.3  Data Volume Per Connection
activity: DataVolumePerConnection
details:
- `destination_ip` [string] IP address of the outbound connection (e.g., 198.51.100.25)
- `data_volume_bytes` [int] Amount of data sent in bytes (e.g., 1048576)
- `connection_duration_seconds` [int] Duration of the connection in seconds (e.g., 60)

#### 1.4.4.4  Port/Protocol Anomaly
activity: PortProtocolAnomaly
details:
- `destination_port` [int] Port number of the outbound connection (e.g., 8080)
- `protocol` [string] Protocol used for the connection (e.g., UDP)

### 1.4.5 IO Activity [ProviderName: IOMonitor]
This section monitors various input/output activities that may indicate ransomware behavior.

#### 1.4.5.1 High CPU Utilization
activity: HighCPUUtilization
details:
- `cpu_usage_percent` [float] CPU usage percentage (e.g., 95.5)

#### 1.4.5.2 High Disk I/O
activity: HighDiskIO
details:
- `disk_read_bytes_per_sec` [int] Disk read bytes per second (e.g., 10485760)
- `disk_write_bytes_per_sec` [int] Disk write bytes per second (e.g., 20971520)

#### 1.4.5.3 Encryption API Call
activity: EncryptionAPICall
details:
- `api_name` [string] Name of the encryption-related API (e.g., CryptEncrypt)
- `process_name` [string] Name of the process making the API call (e.g., ransomware.exe)

## 1.5 Alert Events:
Alert events are generated when the detection logic identifies potential ransomware activity based on the analysis of 
the monitored events. These alerts provide insights into the nature of the detected activity and the involved 
components.

- `RansomwareActivityDetected` [EventType: ALERT]
- `SuspiciousFileSystem Activity` [EventType: ALERT]
- `SuspiciousProcessActivity` [EventType: ALERT]
- `SuspiciousRegistryActivity` [EventType: ALERT]
- `SuspiciousNetworkActivity` [EventType: ALERT]
- `SuspiciousIOActivity` [EventType: ALERT]

Example Alert Event:
```json
{
  "metadata": {
  "event_id": "xxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx",
  "event_type": "ALERT",
  "provider": "AlertHandler"
  "schema_version": "v1,
  "timestamp": "2025-10-18T12:00:00.0000000Z",
  }, 
  "payload": {
    "alert_id": "alert-123456",
    "severity": "High",
    "description": "Ransomware activity detected involving process malware.exe",
    "involved_process_name": "malware.exe",
    "involved_process_id": 1384,
    "involved_process_path": "C:\malware.exe",
    "related_events": [
    {
      ... event details ...
    }
    ]
  }
}
```

AlertHandler generates events with specific `payload` fields according to the type of alert being generated, as outlined
in the sections below.

### 1.5.1 Ransomware Activity Detected [ProviderName: AlertHandler]
This alert indicates that the detection logic has identified behavior consistent with ransomware activity.

### 1.5.2 Suspicious File System Activity [ProviderName: AlertHandler]
This alert indicates that suspicious file system activities have been detected that may be indicative of ransomware 
behavior.

### 1.5.3 Suspicious Process Activity [ProviderName: AlertHandler]
This alert indicates that suspicious process-related activities have been detected that may be indicative of ransomware 
behavior.

### 1.5.4 Suspicious Registry Activity [ProviderName: AlertHandler]
This alert indicates that suspicious registry activities have been detected that may be indicative of ransomware 
behavior.

### 1.5.5 Suspicious Network Activity [ProviderName: AlertHandler]
This alert indicates that suspicious network activities have been detected that may be indicative of ransomware 
behavior.

### 1.5.6 Suspicious IO Activity [ProviderName: AlertHandler]
This alert indicates that suspicious input/output activities have been detected that may be indicative of ransomware 
behavior.

## 1.6 Event Handling

Each event moves through a pipeline. This ensures loose coupling, fault isolation, and high concurrency for real-time 
detection. The event data is handled by `MonitorHandler`. This component is responsible for parsing the event, 
extracting relevant fields, and passing it to the `DetectionEngine` for analysis.

## 1.8 Event Flow
Below simple diagram illustrates the flow diagram of an event through the system:

```plaintext
                                                                                    +------------------+
                                                                  +---------------->|    LogManager    |
                                                                  |                 |                  |
                                                                  |                 +------------------+
                                                                  |                          Λ
                                                                  |                          |
                                                                  |                          |
+------------------+        +------------------+        +------------------+        +------------------+        +------------------+
|  Monitoring      |  --->  |  MonitorHandler  |  --->  |  DetectionEngine |  --->  |   AlertHandler   |  --->  |      Router      |
|  Components      |        |                  |        |                  |        |                  |        |                  |
+------------------+        +------------------+        +------------------+        +------------------+        +------------------+
     Λ  Λ  Λ  Λ                                                   |                          |                            |
     |  |  |  |                                                   |                          |                            |
     |  |  |  |                                                   v                          v                            v
   FileSystemMonitor                                       Event Correlation         +------------------+        +------------------+
   ProcessMonitor                                                                    |     Executor     |        |     Frontend     |
   RegistryMonitor                                                                   |                  |        |                  |
   NetworkMonitor                                                                    +------------------+        +------------------+
   IOMonitor    
```

## 1.9 Event Scheduling

Channels maintain bounded queues to prevent overflow. When queue utilization > 80%, a SYSTEM.Channel.CongestionDetected 
event is emitted. Priority scheduling ensures alerts and system events are processed before low-severity monitors.

## 1.10 Event Schema Versioning
Events include a `schema_version` field in their metadata to indicate the version of the event schema being used. This
allows for backward compatibility and smooth transitions when the event structure is updated. The system validates the 
received events against the specified schema version to ensure proper parsing and handling.

## 1.11 Event Storage
All events, including monitor events and alerts, are stored in a centralized event store for auditing, analysis, and 
historical reference. The event store supports querying based on various criteria such as event type, timestamp, 
severity, and involved components.

## 1.12 Event Schema Registry
The system maintains a schema registry that defines the structure and fields for each event type. This registry ensures 
that all components adhere to a consistent event format, facilitating interoperability and ease of integration across 
different modules. The schema registry is versioned to accommodate changes and updates to the event definitions over 
time. Event schema's are validated against the registry during event generation and processing.

## 2. DETECTION LOGIC
The detection logic aggregates and analyzes the events generated by the various monitoring components. It uses
thresholds, patterns, and correlations to identify potential ransomware activity. Alerts are generated when suspicious
behavior is detected based on the defined criteria.

### 2.1 Alert Correlation
The system continuously monitors and logs events from all Monitors. When an event is generated, it is evaluated  against
the detection logic. The `DetectionEngine` aggregates events over a defined time window and applies correlation rules to
identify patterns indicative of ransomware activity. It looks for combinations of high-risk activities across different 
monitors, such as rapid file modifications, suspicious process creations, and registry changes.

### 2.2 Alert Generation
When the detection logic identifies a pattern of behavior indicative of ransomware activity, an alert is generated. The
alert includes details about the involved processes, the nature of the suspicious activity, and references to the
related events that contributed to the detection. Generated alerts are then forwarded to the `AlertHandler` for system 
notification and logging.

`AlertHandler` is responsible for managing the lifecycle of alerts, including storage, notification, and escalation as 
needed. It forwards alerts to `Executor` for automated responses such as isolating the process, blocking network access, 
or terminating the process. `AlertHandler` forwards alerts to logging systems for record-keeping and further analysis. 
It also forwards alerts to frontend systems for visualization and monitoring by user via `Router`.

### 2.3 Automated Response
The `Executor` component receives alerts from the `AlertHandler` and initiates predefined automated response actions 
based on the severity and nature of the detected ransomware activity. These actions may include isolating the affected 
system, terminating malicious processes, or blocking network connections to prevent further spread of the ransomware.

## 3. MONITORING AND MAINTENANCE
The event architecture includes monitoring and maintenance components to ensure the reliability and performance of the 
ransomware detection system. This includes health checks, performance metrics, and alerting for system anomalies.

### 3.1 Health Monitoring
The system continuously monitors the health of each component, including event providers, handlers, and the detection 
engine. `watchdog` processes periodically check the status of each component and generate `SYSTEM` events if any issues 
are detected, such as component failures or performance degradation.
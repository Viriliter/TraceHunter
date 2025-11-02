# SYSTEM DESIGN
This document describes the event architecture for ransomware detection logic, detailing the structure of events,
monitoring components, and the decision-making process for identifying potential ransomware activity.

# 1. EVENT ARCHITECTURE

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

- FilesystemMonitor `EventType: MONITOR`
- ProcessMonitor `EventType: MONITOR`
- RegistryMonitor `EventType: MONITOR`
- NetworkMonitor `EventType: MONITOR`
- IOMonitor `EventType: MONITOR`
- DetectionEngine `EventType: SYSTEM`
- AlertHandler `EventType: ALERT`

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

### 1.4.1 File System Activity `ProviderName: FilesystemMonitor`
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

### 1.4.2 Process Activity `ProviderName: ProcessMonitor`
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

### 1.4.3 Registry Activity `ProviderName: RegistryMonitor`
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

### 1.4.4 Network Activity `ProviderName: NetworkMonitor`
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

### 1.4.5 IO Activity `ProviderName: IOMonitor`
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

- RansomwareActivityDetected `EventType: ALERT`
- SuspiciousFileSystemActivity `EventType: ALERT`
- SuspiciousProcessActivity `EventType: ALERT`
- SuspiciousRegistryActivity `EventType: ALERT`
- SuspiciousNetworkActivity `EventType: ALERT`
- SuspiciousIOActivity `EventType: ALERT`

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

### 1.5.1 Ransomware Activity Detected `ProviderName: AlertHandler`
This alert indicates that the detection logic has identified behavior consistent with ransomware activity.

### 1.5.2 Suspicious File System Activity `ProviderName: AlertHandler`
This alert indicates that suspicious file system activities have been detected that may be indicative of ransomware 
behavior.

### 1.5.3 Suspicious Process Activity `ProviderName: AlertHandler`
This alert indicates that suspicious process-related activities have been detected that may be indicative of ransomware 
behavior.

### 1.5.4 Suspicious Registry Activity `ProviderName: AlertHandler`
This alert indicates that suspicious registry activities have been detected that may be indicative of ransomware 
behavior.

### 1.5.5 Suspicious Network Activity `ProviderName: AlertHandler`
This alert indicates that suspicious network activities have been detected that may be indicative of ransomware 
behavior.

### 1.5.6 Suspicious IO Activity `ProviderName: AlertHandler`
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
time. Event schemas are validated against the registry during event generation and processing.

# 2. DETECTION LOGIC
The detection logic aggregates and analyzes the events generated by the various monitoring components. It uses
thresholds, patterns, and correlations to identify potential ransomware activity. Alerts are generated when suspicious
behavior is detected based on the defined criteria.

## 2.1 Event Correlation
The system continuously monitors and logs events from all Monitors. When an event is generated, it is evaluated  against
the detection logic. The `DetectionEngine` aggregates events over a defined time window and applies correlation rules to
identify patterns indicative of ransomware activity. It looks for combinations of high-risk activities across different 
monitors, such as rapid file modifications, suspicious process creations, and registry changes. Since ransomware often 
try to trick the operating system into treating its processes as legitimate, `DetectionEngine` pays special attention
to events that involve known system processes exhibiting unusual behavior. These behaviors include spawning child
processes to hide malicious activity, making unauthorized registry changes, or engaging in network communications that 
are atypical for system processes. Event correlation takes into account the context of each event, such as the process 
involved, the time of occurrence. Since identifying each process by its unique process id may obfuscate the 
detection of ransomware activity, the detection engine `DetectionEngine` maintains a mapping of process ids including 
parent-child relationships to accurately track activities across related processes.

### 2.1.1 Time Window Analysis
The `DetectionEngine` analyzes events within a sliding time window to capture rapid sequences of activities that may 
indicate ransomware behavior.

### 2.1.2 Explicit Correlation Rules
The detection logic includes explicit correlation rules that define specific combinations of events that are indicative 
of ransomware activity. For example, a rule may specify that a high rate of file modifications combined with registry 
changes and network connections to known malicious IPs within a short time frame should trigger an alert.

#### 2.1.2.1 Rule Category 1: Core Encryption & Sabotage
##### 2.1.2.1.1: The "Blitzkrieg" Encryption `Thread Level: Critical`

Description: Catches ransomware that encrypts files as fast as possible without prior system interaction.

    IF: A process (PID=X) performs >100 high-entropy file writes to diverse file extensions (e.g., .docx, .pdf, .jpg,  
    .db) within a 60-second window.
    
    AND: The file write rate exceeds a threshold of 10 files/second sustained for 5 seconds.

CORRELATION: Real-time file system monitor data for PID=X.

CONFIDENCE: CRITICAL

MITIGATION: Immediate process termination and host isolation.

##### 2.1.2.1.2: The "Silent Preparation" `Thread Level: High`

Description: Detects the disabling of system recovery before any encryption begins, a major red flag.

    IF: A process (PID=X) successfully executes a command to delete shadow copies (vssadmin delete shadows /all /quiet).
    
    AND: Within the next 120 seconds, any process in its process tree (PID=X or its children) begins high-entropy file 
    writes (Rule 1.1 pattern).

CORRELATION: Process command-line monitoring -> Subsequent file activity from the process tree.

CONFIDENCE: HIGH

MITIGATION: Terminate the entire process tree and alert.

##### 2.1.2.1.3: The "Bootstrap & Destroy" `Thread Level: High`

Description: Catches staged ransomware where a dropper/unpacker process launches the real payload.

    IF: A process (PID=X, e.g., a macro-enabled document) spawns a child process (PID=Y).
    
    AND: The child process (PID=Y) has no digital signature or is signed by an unknown publisher.
    
    AND: Within 30 seconds, the child process (PID=Y) begins the "Blitzkrieg" pattern (Rule 1.1).

CORRELATION: Process ancestry -> Process image verification -> File system activity.

CONFIDENCE: HIGH

#### 2.1.2.2 Rule Category 2: Defense Evasion & Stealth
##### 2.1.2.2.1: The "Living Off the Land" (LotL) Ransomware `Thread Level: Medium-High`

Description: Detects ransomware that uses built-in system tools (like Windows PowerShell or bitsadmin) for malicious 
purposes, making it harder to distinguish from admin activity.

    IF: A system utility process (powershell.exe, cmd.exe, wmic.exe, bcdedit.exe) is launched with a suspicious 
    command-line (e.g., containing -EncodedCommand, Invoke-WebRequest, Delete Shadows, shadowcopy).
    
    AND: The parent process is not a known admin tool (e.g., not explorer.exe for user-initiated) or comes from a 
    suspicious path (e.g., TEMP).
    
    AND: Within 60 seconds, a related process (child or sibling) exhibits high-entropy file writes.

CORRELATION: Process ancestry & command-line analysis -> File system activity.

CONFIDENCE: MEDIUM-HIGH (Prone to false positives, requires careful tuning).

##### 2.1.2.2.2: The "Process Masquerading" `Thread Level: High`

Description: Catches ransomware that renames its executable to mimic a legitimate system process.

    IF: A process is observed with a name like lsass.exe, csrss.exe, or svchost.exe BUT is running from a non-standard 
    directory (e.g., C:\Users\Public\ or C:\Temp\).
    
    AND: This process performs any of the following:
    
    Opens a large number of files for writing.
    
    Makes calls to cryptographic libraries (e.g., bcrypt.dll, advapi32.dll for CryptEncrypt).

CORRELATION: Process image path analysis -> File I/O & API monitoring.

CONFIDENCE: HIGH

##### 2.1.2.2.3: The "Timestomping" Indicator `Thread Level: Medium`

Description: Some ransomware modifies file timestamps to hide its tracks. This is a strong behavioral indicator.

    IF: A process (PID=X) modifies the LastWriteTime or CreationTime of a large number of files it is also writing to.
    
    AND: The file writes are high-entropy.

CORRELATION: File system metadata events -> File content events for the same PID=X.

CONFIDENCE: MEDIUM (Could be backup software, but highly suspicious in this context).

#### 2.1.2.3 Rule Category 3: Discovery & Lateral Movement
##### 2.1.2.3.1: The "Reconnaissance before the Storm" `Thread Level: Medium`

Description: Detects the common ransomware behavior of first enumerating files and network shares to understand the 
scope of the attack.

    IF: A process (PID=X) performs a high volume of FileOpen operations with Read access only, across many different  
    drives and network shares.
    
    AND: Within 180 seconds, the same process (PID=X) or its child switches to a high volume of FileOpen with Write  
    access and begins high-entropy writes.

CORRELATION: File system read pattern -> File system write pattern for the same PID=X.

CONFIDENCE: MEDIUM-HIGH

##### 2.1.2.3.2: The "Network Spider" `Thread Level: High`

Description: Catches ransomware that encrypts network drives, which often requires first discovering them.

    IF: A process (PID=X) is observed accessing files on multiple network shares (\\SERVER\Share1, \\SERVER\Share2).
    
    AND: The same process (PID=X) is writing high-entropy data to both local user directories and these network shares 
    simultaneously.

CORRELATION: File system monitor (path analysis) -> Entropy analysis for the same PID=X.

CONFIDENCE: HIGH

#### 2.1.2.4 Rule Category 4: Impact & Extortion
##### 2.1.2.4.1: The "Double Extortion" Fulfillment `Thread Level: Critical`

Description: The definitive rule for ransomware that steals data before encrypting.

    IF: A process (PID=X) is detected uploading a large volume of data (e.g., >100MB in 5 minutes) to an external IP not
    in a whitelist of cloud services.
    
    AND: Within a subsequent window (e.g., 10 minutes), the same process (PID=X) initiates a "Blitzkrieg" encryption 
    pattern (Rule 1.1).

CORRELATION: Network egress monitoring -> File system encryption activity for the same PID=X.

CONFIDENCE: CRITICAL

##### 2.1.2.4.2: The "Ransom Note Deployment" `Thread Level: High`

Description: Detects the act of dropping the ransom note, which is a clear and final sign of ransomware.

    IF: A process (PID=X) creates a file with a known ransom note name (e.g., README.txt, HOW_TO_DECRYPT.html, 
    DECRYPT_INSTRUCTIONS) in multiple user directories.
    
    AND: The same process (PID=X) is currently or was recently performing high-entropy file writes.

CORRELATION: File system creation events (specific filenames) -> Entropy analysis for the same PID=X.

CONFIDENCE: HIGH (This is often the last event before the user sees the ransom demand).

##### 2.1.2.4.3: The "Wallpaper Change" `Thread Level: High`

Description: Catches ransomware that changes the desktop wallpaper to display the ransom note.

    IF: A process (PID=X) modifies the Windows registry key for the desktop wallpaper 
    (e.g., HKEY_CURRENT_USER\Control Panel\Desktop\Wallpaper).
    
    OR: Writes a file to the system wallpaper directory.
    
    AND: The same process (PID=X) has a high risk score from other file/process activities.

CORRELATION: Registry monitoring -> Existing SuspiciousProcessContext for PID=X.

CONFIDENCE: HIGH

#### 2.1.2.5 Rule Category 5: Behavioral Anomalies
N/A

### 2.1.2 Rule Weights and Scoring
Each correlation rule is assigned a weight based on its confidence level and potential impact. The `DetectionEngine`
calculates a cumulative score for each process based on the rules it triggers. If the score exceeds a predefined 
threshold, an alert is generated.

- Critical Indicators (Score +100): "Blitzkrieg" encryption, "Double Extortion" pattern.
- High Indicators (Score +50): Shadow Copy Deletion, Ransom Note Deployment, Network Spider.
- Medium Indicators (Score +25): LotL behavior, Timestomping, Reconnaissance.
- Low Indicators (Score +10): Unsigned child process, connection to unknown IP.

## 2.2 Decision Tree
The `DetectionEngine` employs a decision tree model to evaluate the aggregated events. Each node in the tree represents 
a specific condition or threshold related to ransomware behavior. The engine traverses the tree based on the 
characteristics of the incoming events, ultimately leading to a decision on whether to generate an alert. The received 
events stored in the event store according to process id defined in the event payload. Decision tree rates the severity 
of the incoming activities based on the number and type of correlated events. Rating performed using a scoring system 
where each type of suspicious activity is assigned a weight. The cumulative score determines the overall severity level 
of the alert (e.g., Low, Medium, High).

## 2.3 Alert Generation
When the detection logic identifies a pattern of behavior indicative of ransomware activity, an alert is generated. The
alert includes details about the involved processes, the nature of the suspicious activity, and references to the
related events that contributed to the detection. Generated alerts are then forwarded to the `AlertHandler` for system 
notification and logging.

## 2.4 Alert Handling
`AlertHandler` is responsible for managing the lifecycle of alerts, including storage, notification, and escalation as 
needed. `AlertHandler` categorizes alerts based on their severity and type. According to the severity level, it 
determines the appropriate response actions. For example, high-severity alerts may trigger immediate automated 
responses, while low-severity alerts may be logged for further analysis. For alerts that require immediate attention, 
the `AlertHandler` forwards them to the `Executor` component for automated response actions. On the other hand, 
lower-severity alerts are logged for record-keeping and further analysis. Additionally, all alerts are forwarded to 
frontend systems via the `Router` component for visualization and monitoring by users.

## 2.5 Automated Responses
The `Executor` component receives high-severity alerts from the `AlertHandler` and initiates predefined automated 
response actions based on the severity and nature of the detected ransomware activity. These actions may include 
isolating the affected system, terminating malicious processes, or blocking network connections to prevent further 
spread of the ransomware.

### 2.5.1 Response Action Definition
Each automated response action is defined with specific criteria, including the conditions under which it should be
triggered, the steps to be taken, and any necessary parameters.

- Level 1: Process Containment

    Process Termination: Kill the malicious process and its entire process tree
    
    File Quarantine: Isolate the malicious executable and related files
    
    Memory Dump: Capture process memory for forensic analysis

- Level 2: Network Containment

    Process Network Block: Block all network access for the specific process
    
    Host Firewall Rules: Add temporary firewall rules to block outbound connections
    
    VLAN Isolation: Move host to isolated network segment via API call to network controller

- Level 3: Host Isolation

    Full Network Disconnect: Disable network interfaces completely
    
    User Session Lock: Lock the user session to prevent further interaction
    
    Admin Alert & Handoff: Escalate to human security team with full context

### 2.5.2 Rule-to-Response Mapping Matrix

| Rule                  | Confidence   | Primary Action                         | Secondary Action                 | Tertiary Action            | Notes                                |
|-----------------------|--------------|----------------------------------------|----------------------------------|----------------------------|--------------------------------------|
| Blitzkrieg Encryption | CRITICAL     | Immediate Process Termination          | Full Host Isolation              | Memory dump & alert        | No delay - maximum damage prevention |
| Silent Preparation    | HIGH         | Terminate Process Tree                 | Block network for process tree   | Alert admin                | Preemptive before encryption starts  |
| Bootstrap & Destroy   | HIGH         | Terminate Child Process + Parent       | Quarantine both executables      | Block network              | Stop the entire attack chain         |
| LotL Ransomware       | MEDIUM-HIGH  | Terminate Process                      | Log detailed command-line        | Alert for review           | Caution with system tools            |
| Process Masquerading  | HIGH         | Immediate Termination                  | File quarantine                  | Block image from executing | Definite malicious process           |
| Timestomping          | MEDIUM       | Terminate Process                      | Alert admin                      | Continue monitoring        | Combined with other indicators       |
| Reconnaissance        | MEDIUM       | Alert & Monitor                        | Increase process monitoring      | No termination yet         | Wait for follow-on activity          |
| Network Spider        | HIGH         | Terminate Process                      | Block network shares for user    | Alert admin                | Prevent lateral encryption           |
| Double Extortion      | CRITICAL     | Immediate Termination + Host Isolation | Block external IPs               | Memory dump                | Critical data theft detected         |
| Ransom Note           | HIGH         | Terminate Process                      | Restore from backup if available | Full host scan             | Attack is complete - damage control  |
| Wallpaper Change      | HIGH         | Terminate Process                      | Session lock                     | Alert admin                | User is about to see ransom demand   |
| Statistical Anomaly   | MEDIUM-HIGH  | Terminate if score >75                 | Alert admin                      | Increase monitoring        | False positives possible             |

### 2.5.3 Technical implementation of Automated Responses
The following code snippets illustrate key components of the automated response implementations. They are not
complete applications but serve to demonstrate the core logic and structure of the response actions.

#### 2.5.3.1 Process Termination Implementation
```python
class MitigationEngine:
    def terminate_process_tree(self, pid: int):
        """Terminate a process and all its children recursively"""
        try:
            # Get all child processes
            child_pids = self.get_child_processes(pid)
            
            # Terminate children first (bottom-up)
            for child_pid in child_pids:
                self.terminate_process_tree(child_pid)
            
            # Terminate the main process
            os.kill(pid, signal.SIGTERM)
            
            # Force kill if not terminated in 2 seconds
            time.sleep(2)
            if self.process_exists(pid):
                os.kill(pid, signal.SIGKILL)
                
            self.logger.info(f"Terminated process tree rooted at PID {pid}")
            
        except Exception as e:
            self.logger.error(f"Failed to terminate process tree {pid}: {e}")
            raise
```
#### 2.5.2 Network Isolation Implementation
```python
    def isolate_host_network(self):
        """Completely disconnect host from network"""
        try:
            # Platform-specific network disable commands
            if platform.system() == "Windows":
                subprocess.run(["netsh", "interface", "set", "interface", "Ethernet", "admin=disable"], check=True)
            elif platform.system() == "Linux":
                subprocess.run(["ip", "link", "set", "eth0", "down"], check=True)
            
            # Block via local firewall as backup
            self.block_all_traffic_firewall()
            
            self.logger.critical("Host network isolation completed")
            
        except Exception as e:
            self.logger.error(f"Network isolation failed: {e}")
            # Fallback: use higher-privilege methods or alert for manual intervention
```

#### 2.5.3 Response Orchestration Engine
```python
class ResponseOrchestrator:
    def __init__(self):
        self.mitigation = MitigationEngine()
        self.alert_system = AlertSystem()
        self.whitelist = self.load_whitelist()
    
    def execute_response(self, alert: Alert):
        """Main response decision and execution function"""
        
        # Check whitelist to prevent false positive damage
        if self.is_whitelisted(alert.process_name, alert.process_path):
            self.logger.warning(f"Whitelisted process triggered alert: {alert.process_name}")
            return
        
        response_plan = self.get_response_plan(alert.rule_id, alert.confidence)
        
        # Execute primary action
        if response_plan.primary_action == "TERMINATE_PROCESS":
            self.mitigation.terminate_process_tree(alert.pid)
            
        elif response_plan.primary_action == "TERMINATE_PROCESS_TREE":
            self.mitigation.terminate_process_tree(alert.parent_pid or alert.pid)
            
        elif response_plan.primary_action == "HOST_ISOLATION":
            self.mitigation.isolate_host_network()
            
        elif response_plan.primary_action == "ALERT_ONLY":
            self.alert_system.send_alert(alert)
        
        # Execute secondary action after primary
        if response_plan.secondary_action == "BLOCK_NETWORK":
            self.mitigation.block_process_network(alert.pid)
            
        elif response_plan.secondary_action == "QUARANTINE_FILES":
            self.mitigation.quarantine_malicious_files(alert.pid)
            
        elif response_plan.secondary_action == "MEMORY_DUMP":
            self.mitigation.capture_process_memory(alert.pid)
        
        # Log all actions for audit
        self.log_response_actions(alert, response_plan)
        
        # Send comprehensive alert to security team
        self.alert_system.send_incident_report(alert, response_plan)
```

### 2.5.4 Response Execution Flow
```plaintext
[Detection Triggered]
        ↓
[Check Process Whitelist] → If whitelisted → [Log & Continue Monitoring]
        ↓
[Determine Confidence Level & Rule Type]
        ↓
[Execute Primary Action Based on Matrix]
        ↓
[Execute Secondary Action]
        ↓
[Execute Tertiary Action if needed]
        ↓
[Log All Actions & Send Alert]
        ↓
[Update Host Risk Score]
        ↓
[Continue Enhanced Monitoring]
```

### 2.5.5 Safety Measures and False Positive Prevention
To prevent false positives from causing unnecessary disruptions, the `ResponseOrchestrator` includes safety checks such 
as whitelisting known good processes and requiring multiple high-confidence indicators before executing disruptive 
actions. To prevent false positives from causing unnecessary disruptions, for high-impact actions like host isolation, 
the system requires multiple high-confidence indicators from at least TWO different rule categories before proceeding.

- `Process Whitelist` Critical system processes and approved applications
- `User Acknowledgment` For medium-confidence alerts, prompt user for confirmation (if time permits)
- `Rollback Capability` Ability to reverse network blocks and restore quarantined files

# 3. MONITORING AND MAINTENANCE
The event architecture includes monitoring and maintenance components to ensure the reliability and performance of the 
ransomware detection system. This includes health checks, performance metrics, and alerting for system anomalies.

## 3.1 Health Monitoring
The system continuously monitors the health of each component, including event providers, handlers, and the detection 
engine. `watchdog` processes periodically check the status of each component and generate `SYSTEM` events if any issues 
are detected, such as component failures or performance degradation.
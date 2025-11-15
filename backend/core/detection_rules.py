"""
Detection Rules Enum
Centralized definition of all ransomware detection rules used across the system.
"""

from enum import Enum
from backend.core.detection_thresholds import RuleCategory, RuleConfidence


class DetectionRule(Enum):
    """
    Enumeration of all detection rules with their keys and descriptions.
    Each rule represents a specific ransomware behavior pattern.
    """

    # ============================================================================
    # Critical Rules – Core Encryption & Sabotage
    # ============================================================================

    RAPID_FILE_ENCRYPTION = (
        "RFE-001",
        "Rapid File Encryption",
        "Triggers when a process attempts to encrypt files extremely quickly—often with multi-threaded or parallelized operations. Ransomware often performs high-speed encryption to maximize damage before detection. This rule detects abnormal write patterns, rapid file transformations, and unusual bursts of cryptographic API use.",
        RuleCategory.CORE_ENCRYPTION_SABOTAGE,
        RuleConfidence.CRITICAL,
        95
    )

    PRE_ENCRYPTION_EXFILTRATION = (
        "PEE-002",
        "Pre-Encryption Exfiltration",
        "Detects attempts to exfiltrate sensitive data before encryption, a hallmark of modern double-extortion ransomware groups. The rule monitors large outbound data transmissions combined with suspicious file access activity. If data leaves the system shortly before encryption spikes, the alert triggers.",
        RuleCategory.C2_NETWORK_COMMUNICATION,
        RuleConfidence.CRITICAL,
        90
    )

    # ============================================================================
    # High Severity – Pre-Encryption Preparation & Sabotage
    # ============================================================================

    RECOVERY_SYSTEM_TAMPERING = (
        "RST-003",
        "Recovery System Tampering",
        "Identifies attempts to disable system recovery mechanisms such as shadow copies, backups, or Windows Recovery configurations. Ransomware frequently destroys backup options to ensure victims cannot restore data. This is often one of the earliest malicious steps taken before encryption begins.",
        RuleCategory.CORE_ENCRYPTION_SABOTAGE,
        RuleConfidence.HIGH,
        85
    )

    DROPPER_PAYLOAD_EXECUTION = (
        "DPE-004",
        "Dropper Payload Execution",
        "Detects a two-stage ransomware attack where a small loader or dropper launches a more destructive encryption payload. The rule monitors suspicious parent-child process relationships, unpacking behavior, or unsigned binaries delivered shortly before encryption starts. This helps catch advanced staged attacks.",
        RuleCategory.DEFENSE_EVASION_STEALTH,
        RuleConfidence.HIGH,
        80
    )

    # ============================================================================
    # High Severity – Defense Evasion & Stealth
    # ============================================================================

    PROCESS_IDENTITY_SPOOFING = (
        "PIS-005",
        "Process Identity Spoofing",
        "Catches malware disguising itself as legitimate system processes (e.g., svchost.exe, explorer.exe). This technique is used heavily by ransomware to avoid security tools and blend into normal process trees. The rule triggers on inconsistent file paths, mismatched signatures, or anomalous behavior for a supposedly trusted process.",
        RuleCategory.DEFENSE_EVASION_STEALTH,
        RuleConfidence.HIGH,
        80
    )

    # ============================================================================
    # High Severity – Discovery & Lateral Movement
    # ============================================================================

    NETWORK_SHARE_ENUMERATION = (
        "NSE-006",
        "Network Share Enumeration",
        "Detects attempts to enumerate or mount network drives and shared folders. Many ransomware families propagate by scanning for accessible SMB shares before encryption. This rule identifies unusual network traversal patterns, excessive directory queries, or remote volume mappings.",
        RuleCategory.DISCOVERY_LATERAL_MOVEMENT,
        RuleConfidence.HIGH,
        75
    )

    # ============================================================================
    # High Severity – C2 & Malicious Networking Behavior
    # ============================================================================

    MALICIOUS_C2_TRAFFIC = (
        "MCT-007",
        "Malicious C2 Traffic",
        "Detects outbound connections to known malicious ports or suspicious external hosts commonly associated with ransomware command-and-control infrastructure. The rule analyzes unusual connection patterns, uncommon ports, and destination reputation. It's essential for catching ransomware communicating with operators.",
        RuleCategory.C2_NETWORK_COMMUNICATION,
        RuleConfidence.HIGH,
        85
    )

    MULTIPORT_PROBING_ACTIVITY = (
        "MPA-008",
        "Multiport Probing Activity",
        "Identifies rapid connection attempts across multiple ports or hosts—behavior consistent with reconnaissance and lateral movement. Ransomware often scans the network to locate additional systems to infect. This rule looks for bursty, sequential, or wide-range port probes.",
        RuleCategory.DISCOVERY_LATERAL_MOVEMENT,
        RuleConfidence.HIGH,
        70
    )

    REPEATED_BEACON_TRAFFIC = (
        "RBT-009",
        "Repeated Beacon Traffic",
        "Detects repetitive, periodic communication to the same external IP or domain, a common behavior of beaconing back to a command server. Beaconing often occurs before encryption or while waiting for operator instructions. This rule highlights low-volume but high-frequency network activity.",
        RuleCategory.C2_NETWORK_COMMUNICATION,
        RuleConfidence.HIGH,
        75
    )

    MASS_DATA_EXFILTRATION = (
        "MDE-010",
        "Mass Data Exfiltration",
        "Triggers when large volumes of data are transmitted externally outside normal patterns. Ransomware actors often steal data before encryption to increase extortion leverage. This rule watches for unusual bandwidth spikes, rare destinations, and high-frequency file read-and-send patterns.",
        RuleCategory.C2_NETWORK_COMMUNICATION,
        RuleConfidence.HIGH,
        85
    )

    TOR_CONNECTION_ACTIVITY = (
        "TCA-011",
        "Tor Connection Activity",
        "Identifies attempts to connect to Tor nodes or initiate Tor client services. Ransomware frequently uses Tor for anonymized communication with operators or exfiltration servers. This rule covers both direct Tor protocol detection and known Tor gateway endpoints.",
        RuleCategory.C2_NETWORK_COMMUNICATION,
        RuleConfidence.HIGH,
        70
    )

    # ============================================================================
    # High Severity – Impact & Extortion Signals
    # ============================================================================

    RANSOM_NOTE_CREATION = (
        "RNC-012",
        "Ransom Note Creation",
        "Flags creation of ransom note files across the file system (e.g., README.txt, HOW_TO_RECOVER_FILES.html). The sudden appearance of multiple identical ransom messages is a strong indicator of active encryption. This rule often triggers late in the attack chain but confirms infection.",
        RuleCategory.IMPACT_EXTORTION,
        RuleConfidence.CRITICAL,
        95
    )

    DESKTOP_WALLPAPER_MODIFICATION = (
        "DWM-013",
        "Desktop Wallpaper Modification",
        "Detects unauthorized changes to desktop wallpaper, commonly used by ransomware to display ransom demands. Since few legitimate applications change wallpaper at scale, this is an important behavioral indicator during the extortion phase.",
        RuleCategory.IMPACT_EXTORTION,
        RuleConfidence.HIGH,
        75
    )

    # ============================================================================
    # Medium-High Severity – LOTL & Recon
    # ============================================================================

    LOTL_TOOL_ABUSE = (
        "LTA-014",
        "LOTL Tool Abuse",
        "Detects misuse of system-native tools such as PowerShell, certutil, vssadmin, wmic, or rundll32 for malicious purposes. Ransomware often avoids custom binaries and instead uses built-in tools to evade signature-based defenses. This rule is crucial for catching sophisticated \"fileless\" ransomware.",
        RuleCategory.DEFENSE_EVASION_STEALTH,
        RuleConfidence.MEDIUM_HIGH,
        70
    )

    FILESYSTEM_RECON_ACTIVITY = (
        "FRA-015",
        "Filesystem Recon Activity",
        "Identifies extensive directory enumeration, file scanning, and metadata collection before encryption. Ransomware typically maps the file system to locate high-value data. This rule detects scanning behavior inconsistent with normal user or application activity.",
        RuleCategory.DISCOVERY_LATERAL_MOVEMENT,
        RuleConfidence.MEDIUM_HIGH,
        65
    )

    # ============================================================================
    # Medium Severity – Anti-Forensics
    # ============================================================================

    FILE_TIMESTAMP_TAMPERING = (
        "FTT-016",
        "File Timestamp Tampering",
        "Detects modifications to file timestamps intended to hide malicious activity or blend into legitimate file histories. Timestomping is used to obscure ransomware's initial execution point. This rule helps track stealth attempts during or after an attack.",
        RuleCategory.ANTI_FORENSICS,
        RuleConfidence.MEDIUM,
        60
    )

    # ============================================================================
    # Low Severity – Suspicious but Not Definitive
    # ============================================================================

    UNSIGNED_CHILD_PROCESS_SPAWN = (
        "UCPS-017",
        "Unsigned Child Process Spawn",
        "Triggers when a trusted or signed parent process spawns an unsigned child binary, which may indicate compromise or process injection. This behavior is frequently used by malware loaders or droppers. It's a weak but valuable precursor indicator.",
        RuleCategory.BEHAVIORAL_ANOMALIES,
        RuleConfidence.LOW,
        45
    )

    SUSPICIOUS_EXTERNAL_CONNECTION = (
        "SEC-018",
        "Suspicious External Connection",
        "Flags outbound connections to unclassified, low-reputation, or rare IP addresses. While this activity may be benign, it's often associated with malware callback attempts. Useful as an early anomaly indicator.",
        RuleCategory.BEHAVIORAL_ANOMALIES,
        RuleConfidence.LOW,
        40
    )

    # ============================================================================
    # Default / Fallback Rule
    # ============================================================================

    DEFAULT = (
        "DEF-000",
        "Default Rule",
        "A default detection rule with no specific behavior",
        RuleCategory.BEHAVIORAL_ANOMALIES,
        RuleConfidence.LOW,
        10
    )

    def __init__(self, rule_id: str, rule_name: str, description: str, category: RuleCategory, confidence: RuleConfidence, score: int):
        """
        Initialize detection rule enum member.

        Args:
            rule_id: Unique identifier for the rule
            rule_name: The display name of the rule
            description: Detailed description of what the rule detects
            category: The category this rule belongs to
            confidence: The confidence level of this rule
            score: The numeric score (0-100) indicating severity
        """
        self._rule_id = rule_id
        self._rule_name = rule_name
        self._description = description
        self._category = category
        self._confidence = confidence
        self._score = score

    @property
    def rule_id(self) -> str:
        """Get the unique identifier of the rule."""
        return self._rule_id

    @property
    def rule_name(self) -> str:
        """Get the display name of the rule."""
        return self._rule_name

    @property
    def description(self) -> str:
        """Get the detailed description of the rule."""
        return self._description

    @property
    def category(self) -> RuleCategory:
        """Get the category of the rule."""
        return self._category

    @property
    def confidence(self) -> RuleConfidence:
        """Get the confidence level of the rule."""
        return self._confidence

    @property
    def score(self) -> int:
        """Get the numeric score of the rule."""
        return self._score

    @classmethod
    def from_name(cls, name: str) -> 'DetectionRule':
        """
        Get a DetectionRule enum by its display name.

        Args:
            name: The display name to search for

        Returns:
            DetectionRule enum member

        Raises:
            ValueError: If no matching rule is found
        """
        for rule in cls:
            if rule.rule_name == name:
                return rule
        raise ValueError(f"No detection rule found with name: {name}")

    @classmethod
    def get_all_names(cls) -> list[str]:
        """Get a list of all rule display names."""
        return [rule.rule_name for rule in cls]

    def __str__(self) -> str:
        """String representation returns the rule name."""
        return self._rule_name

    def __repr__(self) -> str:
        """Detailed representation of the rule."""
        return f"<DetectionRule.{self.name}: {self._rule_id} - {self._rule_name}>"

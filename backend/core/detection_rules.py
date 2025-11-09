"""
Detection Rules Enum
Centralized definition of all ransomware detection rules used across the system.
"""

from enum import Enum


class DetectionRule(Enum):
    """
    Enumeration of all detection rules with their keys and descriptions.
    Each rule represents a specific ransomware behavior pattern.
    """

    # Critical Rules - Core Encryption & Sabotage
    BLITZKRIEG_ENCRYPTION = (
        "Blitzkrieg Encryption",
        "Catches ransomware that encrypts files as fast as possible with aggressive multi-threaded operations"
    )

    DOUBLE_EXTORTION = (
        "Double Extortion Fulfillment",
        "Detects data exfiltration before encryption - the double extortion tactic used by modern ransomware"
    )

    # High Severity Rules - Core Encryption & Sabotage
    SILENT_PREPARATION = (
        "Silent Preparation",
        "Detects disabling of system recovery mechanisms (shadow copies, backups) before encryption starts"
    )

    BOOTSTRAP_DESTROY = (
        "Bootstrap & Destroy",
        "Catches staged ransomware where a dropper launches the encryption payload"
    )

    # High Severity Rules - Defense Evasion & Stealth
    PROCESS_MASQUERADING = (
        "Process Masquerading",
        "Catches ransomware mimicking legitimate system processes to evade detection"
    )

    # High Severity Rules - Discovery & Lateral Movement
    NETWORK_SPIDER = (
        "Network Spider",
        "Catches ransomware attempting to encrypt network drives and shared resources"
    )

    # High Severity Rules - Network & C2 Communication
    C2_COMMUNICATION = (
        "C2 Communication",
        "Detects outbound connections to known malicious ports commonly used by ransomware command and control servers"
    )

    PORT_SCANNING = (
        "Port Scanning",
        "Detects rapid connection attempts to multiple ports indicating reconnaissance or lateral movement"
    )

    HIGH_FREQUENCY_BEACONING = (
        "High-Frequency Beaconing",
        "Catches repetitive network connections to the same endpoint, typical of C2 beaconing behavior"
    )

    DATA_EXFILTRATION = (
        "Data Exfiltration",
        "Detects large volume of data being sent to external IP addresses before encryption"
    )

    TOR_CONNECTION = (
        "Tor Network Connection",
        "Detects connections to Tor network, commonly used by ransomware for anonymous C2 communication"
    )

    # High Severity Rules - Impact & Extortion
    RANSOM_NOTE_DEPLOYMENT = (
        "Ransom Note Deployment",
        "Detects creation of ransom note files across the system"
    )

    WALLPAPER_CHANGE = (
        "Wallpaper Change",
        "Catches ransomware changing desktop wallpaper to display ransom demands"
    )

    # Medium-High Severity Rules
    LOTL_RANSOMWARE = (
        "Living Off the Land Ransomware",
        "Detects ransomware using built-in system tools (PowerShell, certutil, vssadmin) for malicious purposes"
    )

    RECONNAISSANCE = (
        "Reconnaissance before the Storm",
        "Detects file system enumeration and reconnaissance activities before encryption begins"
    )

    # Medium Severity Rules
    TIMESTOMPING = (
        "Timestomping Indicator",
        "Detects file timestamp modification to hide tracks and evade detection"
    )

    # Low Severity Rules
    UNSIGNED_CHILD_PROCESS = (
        "Unsigned Child Process",
        "Catches unsigned processes spawned by trusted parent processes, indicating potential compromise"
    )

    UNKNOWN_IP_CONNECTION = (
        "Unknown IP Connection",
        "Detects outbound connections to suspicious or unknown IP addresses"
    )

    DEFAULT = (
        "Default Rule",
        "A default detection rule with no specific behavior"
    )

    def __init__(self, rule_name: str, description: str):
        """
        Initialize detection rule enum member.

        Args:
            rule_name: The display name of the rule
            description: Detailed description of what the rule detects
        """
        self._rule_name = rule_name
        self._description = description

    @property
    def rule_name(self) -> str:
        """Get the display name of the rule."""
        return self._rule_name

    @property
    def description(self) -> str:
        """Get the detailed description of the rule."""
        return self._description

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
        return f"<DetectionRule.{self.name}: {self._rule_name}>"

"""
Detection Thresholds and Configuration
Centralized configuration for all detection rule thresholds and patterns
"""

from dataclasses import dataclass, field
from typing import List, Set, Dict
from enum import Enum


class RuleConfidence(Enum):
    """Confidence levels for detection rules"""
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM_HIGH = "MEDIUM-HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class RuleCategory(Enum):
    """Categories for detection rules"""
    CORE_ENCRYPTION_SABOTAGE = "Core Encryption & Sabotage"
    DEFENSE_EVASION_STEALTH = "Defense Evasion & Stealth"
    DISCOVERY_LATERAL_MOVEMENT = "Discovery & Lateral Movement"
    C2_NETWORK_COMMUNICATION = "C2 & Network Communication"
    IMPACT_EXTORTION = "Impact & Extortion"
    BEHAVIORAL_ANOMALIES = "Behavioral Anomalies"
    ANTI_FORENSICS = "Anti-Forensics"


@dataclass
class DetectionThresholds:
    """
    Centralized detection thresholds for all ransomware detection rules.
    These values can be tuned based on environment and testing results.
    """

    # ========================================================================
    # RAPID FILE ENCRYPTION
    # ========================================================================
    rapid_encryption_file_count: int = 10
    rapid_encryption_time_window: int = 60  # seconds
    rapid_encryption_files_per_second: float = 10.0
    rapid_encryption_sustained_seconds: int = 5
    rapid_encryption_min_extensions: int = 3

    # Early stage detection (lower thresholds for earlier detection)
    early_encryption_file_count: int = 10
    early_encryption_time_window: int = 30  # seconds
    early_encryption_files_per_second: float = 2.0
    early_encryption_min_extensions: int = 3
    early_encryption_sustained_seconds: int = 10

    # ========================================================================
    # PRE-ENCRYPTION EXFILTRATION
    # ========================================================================
    exfiltration_mb_threshold: int = 100  # MB
    exfiltration_time_window: int = 300  # 5 minutes
    exfiltration_min_encrypted_files: int = 50
    exfiltration_correlation_window: int = 600  # 10 minutes

    # ========================================================================
    # RECOVERY SYSTEM TAMPERING
    # ========================================================================
    recovery_tampering_correlation_window: int = 120  # seconds
    recovery_tampering_min_encrypted_files: int = 10

    # ========================================================================
    # DROPPER PAYLOAD EXECUTION
    # ========================================================================
    dropper_spawn_time_window: int = 30  # seconds
    dropper_child_min_encrypted_files: int = 50

    # ========================================================================
    # PROCESS IDENTITY SPOOFING
    # ========================================================================
    spoofing_min_file_operations: int = 10
    spoofing_min_entropy_files: int = 0  # Any encryption is suspicious

    # ========================================================================
    # NETWORK SHARE ENUMERATION
    # ========================================================================
    network_share_access_threshold: int = 2  # Number of network paths accessed
    mass_exfiltration_mb_threshold: int = 20  # MB threshold for mass exfiltration
    directory_enumeration_threshold: int = 20  # Number of directories accessed

    # ========================================================================
    # MALICIOUS C2 TRAFFIC
    # ========================================================================
    c2_suspicious_ports: List[int] = field(default_factory=lambda: [
        8080, 8443, 4444, 5555, 6666, 7777, 9999, 1337, 31337
    ])
    c2_connection_count_threshold: int = 5
    c2_time_window: int = 300  # 5 minutes

    # ========================================================================
    # MULTIPORT PROBING ACTIVITY
    # ========================================================================
    port_scan_min_ports: int = 10
    port_scan_time_window: int = 60  # seconds
    port_scan_min_hosts: int = 5

    # ========================================================================
    # REPEATED BEACON TRAFFIC
    # ========================================================================
    beacon_min_connections: int = 10
    beacon_time_window: int = 300  # 5 minutes
    beacon_jitter_tolerance: float = 5.0  # seconds
    beacon_periodicity_threshold: float = 0.8  # 80% regular intervals

    # ========================================================================
    # MASS DATA EXFILTRATION
    # ========================================================================
    mass_exfil_mb_threshold: int = 50  # MB
    mass_exfil_time_window: int = 180  # 3 minutes
    mass_exfil_connection_count: int = 3

    # ========================================================================
    # TOR CONNECTION ACTIVITY
    # ========================================================================
    tor_ports: List[int] = field(default_factory=lambda: [9001, 9030, 9050, 9051, 9150])
    tor_connection_threshold: int = 1  # Any Tor connection is suspicious

    # ========================================================================
    # RANSOM NOTE CREATION
    # ========================================================================
    ransom_note_min_encrypted_files: int = 5
    ransom_note_min_note_count: int = 1

    # ========================================================================
    # DESKTOP WALLPAPER MODIFICATION
    # ========================================================================
    wallpaper_min_suspicion_score: float = 40.0

    # ========================================================================
    # LOTL TOOL ABUSE
    # ========================================================================
    lotl_child_min_encrypted_files: int = 5
    lotl_correlation_window: int = 60  # seconds

    # ========================================================================
    # FILESYSTEM RECON ACTIVITY
    # ========================================================================
    recon_min_directories: int = 10
    recon_min_files_modified: int = 20
    recon_time_window: int = 180  # seconds
    recon_read_operations_threshold: int = 50

    # ========================================================================
    # FILE TIMESTAMP TAMPERING
    # ========================================================================
    timestomp_min_encrypted_files: int = 10
    timestomp_modified_to_created_ratio: float = 2.0

    # ========================================================================
    # UNSIGNED CHILD PROCESS SPAWN
    # ========================================================================
    unsigned_child_min_operations: int = 5
    unsigned_child_suspicion_threshold: float = 20.0

    # ========================================================================
    # SUSPICIOUS EXTERNAL CONNECTION
    # ========================================================================
    suspicious_connection_count_threshold: int = 1
    suspicious_connection_time_window: int = 300  # 5 minutes

    # ========================================================================
    # GENERAL THRESHOLDS
    # ========================================================================
    high_entropy_threshold: float = 7.0  # File entropy > 7.0 indicates encryption
    diverse_extensions_threshold: int = 5  # Multiple file types targeted
    mass_deletion_threshold: int = 20  # Mass file deletion
    time_window_seconds: int = 60  # Default time window
    suspicion_score_alert_threshold: float = 70.0  # Trigger alert at this score

    # Multi category requirement for high-impact actions
    multi_category_threshold: int = 2  # Require hits from 2+ categories

    # Rule duplicate prevention
    rule_retrigger_cooldown: int = 30  # Don't re-trigger same rule within 30s

    # File write rate calculation
    file_write_rate_window: int = 5  # seconds
    rapid_file_write_rate: float = 10.0  # files per second

    # ========================================================================
    # THREAT LEVEL THRESHOLDS FOR SCORING
    # ========================================================================
    threat_critical_threshold: float = 100.0  # Critical threat level
    threat_high_threshold: float = 70.0  # High threat level
    threat_medium_threshold: float = 50.0  # Medium threat level


@dataclass
class DetectionPatterns:
    """
    Pattern definitions for detection rules.
    Regular expressions and known indicators.
    """

    # ========================================================================
    # SUSPICIOUS COMMAND-LINE PATTERNS (LOTL Detection)
    # ========================================================================
    suspicious_cmd_patterns: List[str] = field(default_factory=lambda: [
        r'-EncodedCommand',
        r'-enc\s+',
        r'Invoke-WebRequest',
        r'Invoke-Expression',
        r'IEX\s*\(',
        r'Delete\s+Shadows',
        r'shadowcopy',
        r'vssadmin\s+delete\s+shadows',
        r'wmic\s+shadowcopy\s+delete',
        r'bcdedit.*recoveryenabled.*no',
        r'bcdedit.*bootstatuspolicy.*ignoreallfailures',
        r'certutil.*-decode',
        r'certutil.*-urlcache',
        r'bitsadmin.*\/transfer',
        r'reg\s+add.*\\Run',
        r'schtasks.*\/create',
        r'wbadmin.*delete.*catalog',
        r'wbadmin.*delete.*systemstatebackup',
    ])

    # ========================================================================
    # RANSOM NOTE FILENAME PATTERNS
    # ========================================================================
    ransom_note_patterns: List[str] = field(default_factory=lambda: [
        r'README\.txt',
        r'README\.html',
        r'HOW_TO_DECRYPT',
        r'DECRYPT_INSTRUCTIONS',
        r'YOUR_FILES_ARE_ENCRYPTED',
        r'RECOVERY_INSTRUCTIONS',
        r'RESTORE_FILES',
        r'FILES_ENCRYPTED',
        r'.*_ENCRYPTED.*\.txt',
        r'.*_RANSOM.*\.txt',
        r'.*_RECOVERY.*\.txt',
        r'.*_HOW_TO.*\.txt',
        r'HELP_DECRYPT',
        r'unlock_files',
    ])

    # ========================================================================
    # SYSTEM PROCESSES (for Process Identity Spoofing detection)
    # ========================================================================
    system_process_names: Set[str] = field(default_factory=lambda: {
        'lsass.exe', 'csrss.exe', 'svchost.exe', 'smss.exe',
        'winlogon.exe', 'services.exe', 'wininit.exe', 'system',
        'dwm.exe', 'explorer.exe', 'taskhost.exe', 'taskhostw.exe'
    })

    # ========================================================================
    # LIVING OFF THE LAND BINARIES
    # ========================================================================
    lotl_binaries: Set[str] = field(default_factory=lambda: {
        'powershell.exe', 'pwsh.exe', 'cmd.exe', 'wmic.exe',
        'bcdedit.exe', 'certutil.exe', 'bitsadmin.exe',
        'regsvr32.exe', 'mshta.exe', 'rundll32.exe',
        'wscript.exe', 'cscript.exe', 'regasm.exe',
        'vssadmin.exe', 'wbadmin.exe', 'net.exe', 'net1.exe'
    })

    # ========================================================================
    # STANDARD SYSTEM DIRECTORIES
    # ========================================================================
    standard_system_dirs: List[str] = field(default_factory=lambda: [
        r'C:\\Windows\\System32',
        r'C:\\Windows\\SysWOW64',
        r'C:\\Windows\\WinSxS',
    ])

    # ========================================================================
    # SUSPICIOUS FILE EXTENSIONS
    # ========================================================================
    suspicious_new_extensions: Set[str] = field(default_factory=lambda: {
        '.encrypted', '.locked', '.crypto', '.crypted', '.crypt',
        '.enc', '.locky', '.cerber', '.zepto', '.osiris',
        '.wannacry', '.wcry', '.wncry', '.wncryt',
    })

    # ========================================================================
    # REGISTRY WALLPAPER PATHS (for Wallpaper detection)
    # ========================================================================
    wallpaper_registry_keys: List[str] = field(default_factory=lambda: [
        r'Control Panel\\Desktop\\Wallpaper',
        r'Desktop\\Wallpaper',
        r'HKCU\\Control Panel\\Desktop',
    ])

    # ========================================================================
    # SHADOW COPY DELETION INDICATORS
    # ========================================================================
    shadow_copy_deletion_indicators: List[str] = field(default_factory=lambda: [
        'vssadmin delete shadows',
        'vssadmin.exe delete shadows',
        'wmic shadowcopy delete',
        'Delete Shadows All',
        'ShadowCopy Delete',
    ])


@dataclass
class ConfidenceScoring:
    """Score mapping for different confidence levels"""

    scores: Dict[RuleConfidence, int] = field(default_factory=lambda: {
        RuleConfidence.CRITICAL: 100,
        RuleConfidence.HIGH: 50,
        RuleConfidence.MEDIUM_HIGH: 35,
        RuleConfidence.MEDIUM: 25,
        RuleConfidence.LOW: 10,
    })

    def get_score(self, confidence: RuleConfidence) -> int:
        """Get score for a confidence level"""
        return self.scores.get(confidence, 10)


# Singleton instances for easy import
THRESHOLDS = DetectionThresholds()
PATTERNS = DetectionPatterns()
CONFIDENCE_SCORING = ConfidenceScoring()


def load_thresholds_from_config(config: dict) -> DetectionThresholds:
    """
    Load thresholds from configuration dictionary.
    Allows overriding default values from config file.

    Args:
        config: Configuration dictionary with threshold overrides

    Returns:
        DetectionThresholds instance with values from config
    """
    thresholds = DetectionThresholds()

    if 'detection_thresholds' in config:
        threshold_config = config['detection_thresholds']

        # Update thresholds from config
        for key, value in threshold_config.items():
            if hasattr(thresholds, key):
                setattr(thresholds, key, value)

    return thresholds


def load_patterns_from_config(config: dict) -> DetectionPatterns:
    """
    Load patterns from configuration dictionary.
    Allows overriding default patterns from config file.

    Args:
        config: Configuration dictionary with pattern overrides

    Returns:
        DetectionPatterns instance with values from config
    """
    patterns = DetectionPatterns()

    if 'detection_patterns' in config:
        pattern_config = config['detection_patterns']

        # Update patterns from config
        for key, value in pattern_config.items():
            if hasattr(patterns, key):
                setattr(patterns, key, value)

    return patterns

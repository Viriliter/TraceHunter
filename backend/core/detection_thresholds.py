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
    # These thresholds determine when alerts are generated
    # Lowered for faster ransomware detection with child process propagation
    # ========================================================================
    threat_critical_threshold: float = 100.0   # Critical threat level (immediate action required)
    threat_high_threshold: float = 70.0       # High threat level (likely ransomware)
    threat_medium_threshold: float = 50.0     # Medium threat level (suspicious activity)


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

    # A ransom note is something the victim can open; restore_files.py is not one
    ransom_note_extensions: Set[str] = field(default_factory=lambda: {
        '', '.txt', '.html', '.htm', '.hta', '.rtf', '.url', '.bmp', '.png', '.jpg'
    })

    # Names that ordinary software uses too. They only count as a ransom note if the process also
    # encrypted files (ransom_note_min_encrypted_files).
    generic_ransom_note_patterns: Set[str] = field(default_factory=lambda: {
        r'README\.txt',
        r'README\.html',
        r'.*_RECOVERY.*\.txt',
        r'.*_HOW_TO.*\.txt',
    })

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
        'vssadmin.exe', 'wbadmin.exe', 'net.exe', 'net1.exe',
        'schtasks.exe', 'reg.exe'
    })

    # ========================================================================
    # LEGITIMATE DEVELOPER TOOLS (Excluded from LOTL detection)
    # These tools are commonly used by developers and should not trigger alerts
    # ========================================================================
    legitimate_developer_tools: Set[str] = field(default_factory=lambda: {
        'git.exe', 'svn.exe', 'hg.exe',  # Version control systems
        'node.exe', 'npm.exe', 'yarn.exe',  # Node.js tools
        'python.exe', 'pythonw.exe', 'pip.exe',  # Python tools
        'ruby.exe', 'gem.exe', 'bundle.exe',  # Ruby tools
        'java.exe', 'javac.exe', 'mvn.exe', 'gradle.exe',  # Java tools
        'dotnet.exe', 'msbuild.exe', 'nuget.exe',  # .NET tools
        'make.exe', 'cmake.exe', 'ninja.exe',  # Build tools
        'gcc.exe', 'g++.exe', 'clang.exe',  # Compilers
        'docker.exe', 'kubectl.exe',  # Container tools
        'code.exe', 'devenv.exe',  # IDEs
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
    # SUSPICIOUS FILE EXTENSIONS (all lowercase for case-insensitive matching)
    # The detection engine converts file extensions to lowercase before checking
    # ========================================================================
    suspicious_new_extensions: Set[str] = field(default_factory=lambda: {
        # Common ransomware extensions
        '.encrypted', '.locked', '.crypto', '.crypted', '.crypt',
        '.enc', '.locky', '.cerber', '.zepto', '.osiris',
        # WannaCry variants
        '.wannacry', '.wcry', '.wncry', '.wncryt',
        # Other known ransomware extensions
        '.ryuk', '.dharma', '.phobos', '.maze', '.revil',
        '.conti', '.lockbit', '.blackcat', '.hive',
        # Generic suspicious extensions
        '.aes', '.aes256', '.rsa', '.key', '.pay', '.ransom',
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

    # ========================================================================
    # CRYPTO LIBRARIES - Windows Native
    # Standard Windows crypto APIs (not third-party libraries)
    # ========================================================================
    windows_crypto_libraries: Set[str] = field(default_factory=lambda: {
        'bcrypt.dll',       # Windows CNG (Cryptography Next Generation)
        'advapi32.dll',     # Advanced Windows API (includes CryptoAPI)
        'crypt32.dll',      # Windows Crypto API
        'cryptbase.dll',    # Crypto base support
        'cryptsp.dll',      # Crypto service provider
        'ncrypt.dll',       # Windows CNG key storage
        'ncryptprov.dll'    # CNG provider
    })

    # ========================================================================
    # CRYPTO LIBRARIES - .NET Framework
    # Used by PowerShell and .NET applications
    # ========================================================================
    dotnet_crypto_libraries: Set[str] = field(default_factory=lambda: {
        'system.security.cryptography.algorithms.dll',
        'system.security.cryptography.primitives.dll',
        'system.security.cryptography.cng.dll',
        'system.security.cryptography.csp.dll',
        'system.security.cryptography.encoding.dll',
        'system.security.cryptography.x509certificates.dll',
        'system.security.cryptography.dll',
        'system.security.cryptography.ni.dll',  # Native Image (NGEN compiled)
        'clrjit.dll',  # JIT compiler (often loads with crypto)
    })

    # ========================================================================
    # WHITELISTED .NET FRAMEWORK DLLS
    # Legitimate system DLLs that should NOT trigger alerts
    # ========================================================================
    whitelisted_dotnet_dlls: Set[str] = field(default_factory=lambda: {
        # PowerShell core DLLs
        'microsoft.powershell.security.dll',
        'microsoft.powershell.security.ni.dll',
        'microsoft.powershell.commands.utility.dll',
        'microsoft.powershell.commands.utility.ni.dll',
        'microsoft.powershell.consolehost.dll',
        'microsoft.powershell.consolehost.ni.dll',
        # .NET Framework system DLLs
        'system.configuration.dll',
        'system.configuration.ni.dll',
        'system.web.dll',
        'system.web.ni.dll',
        'system.core.dll',
        'system.core.ni.dll',
        'system.dll',
        'system.ni.dll',
        'system.xml.dll',
        'system.xml.ni.dll',
        'system.management.automation.dll',
        'system.management.automation.ni.dll',
        'system.net.http.dll',
        'system.net.http.ni.dll',
        # .NET Framework data/management DLLs (commonly loaded)
        'system.data.dll',
        'system.data.ni.dll',
        'system.transactions.dll',
        'system.transactions.ni.dll',
        'system.numerics.dll',
        'system.numerics.ni.dll',
        'system.directoryservices.dll',
        'system.directoryservices.ni.dll',
        'system.management.dll',
        'system.management.ni.dll',
        'microsoft.management.infrastructure.dll',
        'microsoft.management.infrastructure.ni.dll',
        'system.runtime.serialization.dll',
        'system.runtime.serialization.ni.dll',
        'system.servicemodel.dll',
        'system.servicemodel.ni.dll',
        'system.identitymodel.dll',
        'system.identitymodel.ni.dll',
        # CLR/Runtime DLLs
        'clr.dll',
        'clrjit.dll',
        'mscorlib.dll',
        'mscorlib.ni.dll',
        'mscoreei.dll',
        'mscoree.dll',
        # Windows system DLLs that are common
        'kernel32.dll',
        'ntdll.dll',
        'user32.dll',
        'ole32.dll',
        'oleaut32.dll',
        'msvcrt.dll',
        'rpcrt4.dll',
        'sechost.dll',
        'sspicli.dll',
        'combase.dll',
        'ucrtbase.dll',
        'vcruntime140.dll',
        'vcruntime140_clr0400.dll',
    })

    # ========================================================================
    # WHITELISTED .NET NATIVEIMAGES PATHS
    # DLLs loaded from these paths are trusted system assemblies
    # ========================================================================
    whitelisted_dotnet_paths: List[str] = field(default_factory=lambda: [
        r'c:\windows\assembly\nativeimages',
        r'c:\windows\microsoft.net\assembly',
        r'c:\windows\microsoft.net\framework',
        r'c:\windows\microsoft.net\framework64',
    ])

    # ========================================================================
    # LEGITIMATE SYSTEM PROCESSES
    # Windows processes that commonly load unsigned modules legitimately
    # ========================================================================
    legitimate_system_processes: Set[str] = field(default_factory=lambda: {
        'conhost.exe',      # Console Window Host
        'dllhost.exe',      # COM Surrogate
        'svchost.exe',      # Service Host
        'explorer.exe',     # Windows Explorer
        'rundll32.exe',     # Run DLL as App
        'taskhost.exe',     # Task Host Process
        'taskhostw.exe'     # Task Host Window
    })

    # ========================================================================
    # LEGITIMATE RUNTIME DLLS
    # Common development/runtime DLLs that are often unsigned but legitimate
    # ========================================================================
    legitimate_runtime_dlls: Set[str] = field(default_factory=lambda: {
        # Python runtime (all versions)
        'python27.dll', 'python36.dll', 'python37.dll', 'python38.dll', 'python39.dll',
        'python310.dll', 'python311.dll', 'python312.dll', 'python313.dll',
        '_ctypes.pyd', 'unicodedata.pyd', '_socket.pyd',
        # Node.js / V8
        'node.dll', 'v8.dll',
        # Java runtime
        'jvm.dll', 'java.dll', 'javaw.dll',
        # .NET runtime (user-installed versions)
        'clrjit.dll', 'coreclr.dll',
        # Ruby runtime
        'msvcrt-ruby.dll', 'x64-msvcrt-ruby.dll',
        # Common C/C++ runtimes (user-installed)
        'msvcp140.dll', 'vcruntime140.dll', 'ucrtbase.dll'
    })

    # ========================================================================
    # SUSPICIOUS MODULE NAME PATTERNS
    # Keywords that indicate potentially malicious modules
    # ========================================================================
    suspicious_module_name_patterns: List[str] = field(default_factory=lambda: [
        'inject', 'loader', 'payload', 'stub', 'dropper',
        'crypt', 'lock', 'ransom', 'encrypt'
    ])

    # ========================================================================
    # MALWARE COMMON CRYPTO DLLS
    # Crypto libraries frequently abused by ransomware
    # These are legitimate libraries but suspicious from unusual locations
    # ========================================================================
    malware_common_crypto_dlls: Dict[str, str] = field(default_factory=lambda: {
        # OpenSSL variants (heavily used by ransomware)
        'libeay32.dll': 'OpenSSL crypto library',
        'ssleay32.dll': 'OpenSSL SSL library',
        'libcrypto-1_1.dll': 'OpenSSL 1.1 crypto',
        'libcrypto-1_1-x64.dll': 'OpenSSL 1.1 crypto (x64)',
        'libssl-1_1.dll': 'OpenSSL 1.1 SSL',
        'libssl-1_1-x64.dll': 'OpenSSL 1.1 SSL (x64)',
        'libcrypto-3.dll': 'OpenSSL 3.0 crypto',
        'libcrypto-3-x64.dll': 'OpenSSL 3.0 crypto (x64)',
        # Crypto++ library
        'cryptopp.dll': 'Crypto++ library',
        'cryptlib.dll': 'Crypto++ library variant',
        # Botan crypto library
        'botan.dll': 'Botan crypto library',
        'botan-2.dll': 'Botan crypto library v2',
        # libsodium (modern crypto library, used by some ransomware)
        'libsodium.dll': 'libsodium crypto library',
        'libsodium-23.dll': 'libsodium crypto library',
        # Mbed TLS (formerly PolarSSL)
        'mbedtls.dll': 'Mbed TLS library',
        'mbedcrypto.dll': 'Mbed crypto library',
        # LibTomCrypt
        'libtomcrypt.dll': 'LibTomCrypt library',
        # GnuTLS
        'libgnutls.dll': 'GnuTLS library',
        'libgcrypt.dll': 'GnuTLS crypto component',
        # WolfSSL (formerly CyaSSL)
        'wolfssl.dll': 'WolfSSL library',
        'cyassl.dll': 'CyaSSL (old WolfSSL)',
        # ChaCha20/Poly1305 implementations
        'chacha20.dll': 'ChaCha20 cipher',
        'poly1305.dll': 'Poly1305 MAC',
    })

    # ========================================================================
    # CRYPTO ALGORITHM NAME PATTERNS
    # Patterns in module names that suggest cryptographic functionality
    # ========================================================================
    crypto_algorithm_patterns: List[str] = field(default_factory=lambda: [
        'aes', 'rsa', 'chacha', 'salsa', 'serpent', 'twofish',
        'blowfish', 'rc4', 'rc6', 'des', '3des', 'sha256', 'sha512',
        'x25519', 'ed25519', 'curve25519'
    ])

    # ========================================================================
    # SYSTEM PROCESS LEGITIMATE PATHS
    # Maps system process names to their allowed execution paths
    # ========================================================================
    system_process_legitimate_paths: Dict[str, List[str]] = field(default_factory=lambda: {
        'svchost.exe': [r'c:\windows\system32', r'c:\windows\syswow64'],
        'lsass.exe': [r'c:\windows\system32'],
        'csrss.exe': [r'c:\windows\system32', r'c:\windows\syswow64'],
        'winlogon.exe': [r'c:\windows\system32'],
        'smss.exe': [r'c:\windows\system32'],
        'services.exe': [r'c:\windows\system32'],
        'explorer.exe': [r'c:\windows'],
        'wininit.exe': [r'c:\windows\system32'],
        'taskhost.exe': [r'c:\windows\system32'],
        'taskhostw.exe': [r'c:\windows\system32'],
    })

    # ========================================================================
    # LOTL TOOL SUSPICIOUS PATTERNS
    # Detailed patterns for Living Off The Land tool abuse detection
    # Maps tool names to their suspicious command-line patterns with descriptions
    # ========================================================================
    lotl_tool_patterns: Dict[str, Dict[str, str]] = field(default_factory=lambda: {
        'powershell': {
            '-encodedcommand': 'Encoded command execution (obfuscation)',
            '-enc ': 'Encoded command execution (obfuscation)',
            '-e ': 'Encoded command execution (obfuscation)',
            'invoke-expression': 'Dynamic code execution (Invoke-Expression)',
            'invoke-webrequest': 'Remote web request (potential download)',
            'iex': 'Dynamic code execution (IEX alias)',
            'downloadstring': 'Remote code download (DownloadString)',
            'downloadfile': 'Remote file download (DownloadFile)',
            'bypass': 'Execution policy bypass',
            'hidden': 'Hidden window execution',
            '-w hidden': 'Hidden window execution',
            'frombase64string': 'Base64 decoding (potential obfuscation)',
        },
        'certutil': {
            '-decode': 'File decoding (potential payload extraction)',
            '-urlcache': 'URL cache manipulation (file download)',
            '-f': 'Force operation (bypassing prompts)',
            'http': 'HTTP download attempt',
        },
        'wmic': {
            'process call create': 'Remote process execution',
            'shadowcopy delete': 'Shadow copy deletion (anti-recovery)',
        },
        'vssadmin': {
            'delete shadows': 'Shadow copy deletion (anti-recovery)',
        },
        'bcdedit': {
            'recoveryenabled': 'Disabling recovery options (anti-recovery)',
            'bootstatuspolicy': 'Modifying boot policy (anti-recovery)',
            'ignoreallfailures': 'Ignoring boot failures (anti-recovery)',
        },
        'bitsadmin': {
            '/transfer': 'Background file transfer (potential download)',
            '/download': 'File download using BITS',
        },
        'wbadmin': {
            'delete catalog': 'Deleting backup catalog (anti-recovery)',
            'delete systemstatebackup': 'Deleting system state backup (anti-recovery)',
        },
        'schtasks': {
            '/create': 'Creating scheduled task (persistence)',
        },
        'reg': {
            'add': 'Registry modification (potential persistence)',
        },
        'rundll32': {
            'javascript:': 'JavaScript execution (code injection)',
            'http': 'HTTP URL loading (remote code execution)',
        },
    })

    # ========================================================================
    # TOR NETWORK PORTS
    # Ports commonly used by Tor for anonymized communication
    # ========================================================================
    tor_network_ports: Set[int] = field(default_factory=lambda: {
        9001, 9030, 9040, 9050, 9051, 9150
    })

    # ========================================================================
    # .NET CRYPTOGRAPHY API PATTERNS
    # Patterns in PowerShell command lines indicating crypto API usage
    # Used to detect fileless encryption without external crypto DLLs
    # ========================================================================
    dotnet_crypto_api_patterns: List[str] = field(default_factory=lambda: [
        # AES encryption/decryption
        'system.security.cryptography.aes',
        'aes::create',
        'aescryptoserviceprovider',
        'aesmanaged',
        # RSA encryption
        'system.security.cryptography.rsa',
        'rsa::create',
        'rsacryptoserviceprovider',
        # DES/3DES
        'descryptoserviceprovider',
        'tripledescryptoserviceprovider',
        # Encryption/decryption operations
        'createencryptor',
        'createdecryptor',
        'transformfinalblock',
        'cryptostream',
        # Hash algorithms (often used with encryption)
        'sha256managed',
        'sha512managed',
        'md5cryptoserviceprovider',
        # Other crypto operations
        'system.security.cryptography.randomnumbergenerator',
        'rngcryptoserviceprovider',
        'derivedbytes',
        'rfc2898derivebytes',  # Password-based key derivation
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

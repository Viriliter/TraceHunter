"""
Configuration validation module for RansomwareDetector
Validates all configuration parameters to ensure they are within acceptable ranges
"""
import os
from typing import Dict, List, Any, Tuple


class ConfigValidator:
    """Validates configuration parameters"""

    # Define validation rules for each configuration parameter
    VALIDATION_RULES = {
        'detection.entropy_threshold': {
            'type': (int, float),
            'min': 0,
            'max': 8,
            'description': 'Entropy threshold must be between 0 and 8'
        },
        'detection.file_operation_threshold': {
            'type': int,
            'min': 1,
            'max': 10000,
            'description': 'File operation threshold must be between 1 and 10000'
        },
        'detection.rapid_deletion_threshold': {
            'type': int,
            'min': 1,
            'max': 1000,
            'description': 'Rapid deletion threshold must be between 1 and 1000'
        },
        'detection.time_window_seconds': {
            'type': int,
            'min': 1,
            'max': 300,
            'description': 'Time window must be between 1 and 300 seconds'
        },
        'detection.suspicion_score_alert_threshold': {
            'type': (int, float),
            'min': 0,
            'max': 100,
            'description': 'Suspicion score threshold must be between 0 and 100'
        },
        'detection.enable_machine_learning': {
            'type': bool,
            'description': 'Machine learning must be a boolean value'
        },
        'response.auto_response_enabled': {
            'type': bool,
            'description': 'Auto response must be a boolean value'
        },
        'logging.level': {
            'type': int,
            'min': 0,
            'max': 4,
            'description': 'Logging level must be between 0 (TRACE) and 4 (ERROR)'
        },
        'logging.console.enabled': {
            'type': bool,
            'description': 'Console logging must be a boolean value'
        },
        'logging.file.enabled': {
            'type': bool,
            'description': 'File logging must be a boolean value'
        },
        'logging.file.max_size_mb': {
            'type': int,
            'min': 1,
            'max': 1000,
            'description': 'Max log file size must be between 1 and 1000 MB'
        },
        'logging.file.backup_count': {
            'type': int,
            'min': 1,
            'max': 100,
            'description': 'Backup count must be between 1 and 100'
        }
    }

    @staticmethod
    def validate_value(key: str, value: Any) -> Tuple[bool, str]:
        """
        Validate a single configuration value

        Args:
            key: Configuration key (e.g., 'detection.entropy_threshold')
            value: Value to validate

        Returns:
            Tuple of (is_valid, error_message)
        """
        if key not in ConfigValidator.VALIDATION_RULES:
            # No validation rule defined, accept the value
            return True, ""

        rule = ConfigValidator.VALIDATION_RULES[key]

        # Type validation
        expected_type = rule.get('type')
        if expected_type and not isinstance(value, expected_type):
            return False, f"{rule['description']}: Invalid type (expected {expected_type})"

        # Min/max validation for numeric types
        if isinstance(value, (int, float)):
            min_val = rule.get('min')
            max_val = rule.get('max')

            if min_val is not None and value < min_val:
                return False, f"{rule['description']}: Value {value} is below minimum {min_val}"

            if max_val is not None and value > max_val:
                return False, f"{rule['description']}: Value {value} exceeds maximum {max_val}"

        return True, ""

    @staticmethod
    def validate_config(config: Dict[str, Any]) -> Tuple[bool, List[str]]:
        """
        Validate entire configuration object

        Args:
            config: Configuration dictionary

        Returns:
            Tuple of (is_valid, list_of_errors)
        """
        errors = []

        # Flatten the config dictionary for validation
        flat_config = ConfigValidator._flatten_dict(config)

        for key, value in flat_config.items():
            is_valid, error_msg = ConfigValidator.validate_value(key, value)
            if not is_valid:
                errors.append(f"{key}: {error_msg}")

        return len(errors) == 0, errors

    @staticmethod
    def _flatten_dict(d: Dict, parent_key: str = '', sep: str = '.') -> Dict:
        """Flatten nested dictionary with dot notation"""
        items = []
        for k, v in d.items():
            new_key = f"{parent_key}{sep}{k}" if parent_key else k
            if isinstance(v, dict):
                items.extend(ConfigValidator._flatten_dict(v, new_key, sep=sep).items())
            else:
                items.append((new_key, v))
        return dict(items)

    @staticmethod
    def validate_path(path: str) -> Tuple[bool, str, Dict[str, Any]]:
        """
        Validate if a path exists and return metadata

        Args:
            path: File or directory path

        Returns:
            Tuple of (exists, normalized_path, metadata)
        """
        try:
            # Normalize path
            normalized = os.path.normpath(path)

            # Check if path exists
            exists = os.path.exists(normalized)

            metadata = {
                'exists': exists,
                'normalized_path': normalized,
                'is_file': os.path.isfile(normalized) if exists else None,
                'is_dir': os.path.isdir(normalized) if exists else None,
                'is_absolute': os.path.isabs(normalized)
            }

            return exists, normalized, metadata

        except Exception as e:
            return False, path, {
                'exists': False,
                'error': str(e),
                'normalized_path': path
            }

    @staticmethod
    def validate_process_path(path: str) -> Tuple[bool, str, Dict[str, Any]]:
        """
        Validate process executable path

        Args:
            path: Process executable path

        Returns:
            Tuple of (is_valid, message, metadata)
        """
        exists, normalized, metadata = ConfigValidator.validate_path(path)

        if not exists:
            return False, f"Process executable not found: {path}", metadata

        if not metadata.get('is_file'):
            return False, f"Path is not a file: {path}", metadata

        # Check if it's an executable (has .exe extension on Windows)
        if not path.lower().endswith(('.exe', '.com', '.bat', '.cmd')):
            return False, f"Path does not appear to be an executable: {path}", metadata

        return True, "Valid process path", metadata

    @staticmethod
    def validate_directory_path(path: str) -> Tuple[bool, str, Dict[str, Any]]:
        """
        Validate directory path

        Args:
            path: Directory path

        Returns:
            Tuple of (is_valid, message, metadata)
        """
        exists, normalized, metadata = ConfigValidator.validate_path(path)

        if not exists:
            return False, f"Directory not found: {path}", metadata

        if not metadata.get('is_dir'):
            return False, f"Path is not a directory: {path}", metadata

        return True, "Valid directory path", metadata

    @staticmethod
    def validate_whitelist(processes: List[str], directories: List[str]) -> Dict[str, Any]:
        """
        Validate whitelist paths and return detailed validation results

        Args:
            processes: List of process paths
            directories: List of directory paths

        Returns:
            Dictionary with validation results for each path
        """
        results = {
            'processes': [],
            'directories': [],
            'valid': True
        }

        # Validate process paths
        for process_path in processes:
            if not process_path or not process_path.strip():
                continue

            is_valid, message, metadata = ConfigValidator.validate_process_path(process_path)
            results['processes'].append({
                'path': process_path,
                'valid': is_valid,
                'message': message,
                'metadata': metadata
            })

            if not is_valid:
                results['valid'] = False

        # Validate directory paths
        for dir_path in directories:
            if not dir_path or not dir_path.strip():
                continue

            is_valid, message, metadata = ConfigValidator.validate_directory_path(dir_path)
            results['directories'].append({
                'path': dir_path,
                'valid': is_valid,
                'message': message,
                'metadata': metadata
            })

            if not is_valid:
                results['valid'] = False

        return results

    @staticmethod
    def get_parameter_constraints() -> Dict[str, Dict[str, Any]]:
        """
        Get all parameter constraints for frontend display

        Returns:
            Dictionary of parameter constraints
        """
        constraints = {}

        for key, rule in ConfigValidator.VALIDATION_RULES.items():
            constraints[key] = {
                'type': rule.get('type').__name__ if not isinstance(rule.get('type'), tuple)
                       else [t.__name__ for t in rule.get('type')],
                'min': rule.get('min'),
                'max': rule.get('max'),
                'description': rule.get('description')
            }

        return constraints


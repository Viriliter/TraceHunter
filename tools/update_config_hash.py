#!/usr/bin/env python3
"""
Test script to calculate and update config.yaml hash.

This script solves the circular dependency problem by:
1. Loading the config file
2. Removing the existing config_hash section
3. Calculating hash of the remaining config
4. Adding the new hash back to the config
5. Saving the updated config

The key insight is that the hash is calculated EXCLUDING the config_hash
field itself, so updating it doesn't invalidate the hash.
"""

import json
import yaml
import hashlib
from datetime import datetime
from pathlib import Path
from typing import Dict, Any
from enum import Enum


class HashAlgorithm(Enum):
    """Enum for supported hash algorithms."""
    MD5 = 'md5'
    SHA1 = 'sha1'
    SHA256 = 'sha256'
    SHA512 = 'sha512'

    def __str__(self):
        return self.value


def calculate_data_hash(data: str, algorithm: HashAlgorithm) -> str:
    """
    Calculate hash of a string data using specified algorithm.
    This is a standalone version that doesn't import from backend.

    Args:
        data: String data to hash
        algorithm: Hash algorithm to use (md5, sha1, sha256, sha512)

    Returns:
        Hex string of the hash
    """
    # Create hash object based on algorithm
    if algorithm == HashAlgorithm.MD5:
        hasher = hashlib.md5()
    elif algorithm == HashAlgorithm.SHA1:
        hasher = hashlib.sha1()
    elif algorithm == HashAlgorithm.SHA256:
        hasher = hashlib.sha256()
    elif algorithm == HashAlgorithm.SHA512:
        hasher = hashlib.sha512()
    else:
        raise ValueError(f"Unsupported hash algorithm: {algorithm}")

    hasher.update(data.encode('utf-8'))
    return hasher.hexdigest()


def calculate_config_hash(config_dict: Dict[str, Any]) -> str:
    """
    Calculate SHA256 hash of configuration data (excluding hash field).

    This matches the logic in ConfigurationManager._calculate_config_hash()

    Args:
        config_dict: Configuration dictionary

    Returns:
        Hex string of SHA256 hash
    """
    # Remove hash field if present (this solves the circular dependency)
    config_copy = config_dict.copy()
    config_copy.pop("config_hash", None)

    # Convert to JSON string with deterministic ordering
    json_string = json.dumps(config_copy, sort_keys=True)

    # Calculate SHA256 using local function (no backend import)
    return calculate_data_hash(json_string, algorithm=HashAlgorithm.SHA256)


def update_config_hash(config_path: str, dry_run: bool = False) -> None:
    """
    Update the hash in a config file.

    Args:
        config_path: Path to the config file
        dry_run: If True, only show what would be done without modifying the file
    """
    config_file = Path(config_path)

    if not config_file.exists():
        print(f"❌ Error: Config file not found: {config_path}")
        return

    print(f"📄 Reading config from: {config_path}")

    # Load the config
    with open(config_file, 'r', encoding='utf-8') as f:
        config = yaml.safe_load(f)

    # Store old hash if present
    old_hash_info = config.get("config_hash")
    old_hash = old_hash_info.get("hash") if old_hash_info else None

    # Calculate new hash (excluding config_hash field)
    new_hash = calculate_config_hash(config)

    # Display results
    print(f"\nHash Comparison:")
    if old_hash:
        print(f"   Old hash: {old_hash}")
        print(f"   New hash: {new_hash}")
        if old_hash == new_hash:
            print(f"   ✅ Hashes match - config is valid!")
        else:
            print(f"   ⚠️  Hashes differ - config has been modified")
    else:
        print(f"   No existing hash found")
        print(f"   New hash: {new_hash}")

    # Update the config with new hash
    config["config_hash"] = {
        "algorithm": HashAlgorithm.SHA256.value,
        "hash": new_hash,
        "timestamp": datetime.now().isoformat()
    }

    if dry_run:
        print(f"\nDRY RUN - No changes written to file")
        print(f"   Would update config_hash section with:")
        print(f"   - algorithm: sha256")
        print(f"   - hash: {new_hash}")
        print(f"   - timestamp: {config['config_hash']['timestamp']}")
    else:
        # Write back to file
        print(f"\nWriting updated config back to: {config_path}")
        with open(config_file, 'w', encoding='utf-8') as f:
            yaml.dump(config, f, default_flow_style=False, sort_keys=False, allow_unicode=True)

        print(f"Config hash updated successfully!")

        # Verify the update
        print(f"\nVerifying update...")
        with open(config_file, 'r', encoding='utf-8') as f:
            verify_config = yaml.safe_load(f)

        verify_hash = calculate_config_hash(verify_config)
        stored_hash = verify_config.get("config_hash", {}).get("hash")

        if verify_hash == stored_hash:
            print(f"✅ Verification passed - hash is correct!")
        else:
            print(f"❌ Verification failed - hash mismatch!")
            print(f"   Expected: {verify_hash}")
            print(f"   Got:      {stored_hash}")


def main():
    """Main entry point for the script."""
    import argparse

    parser = argparse.ArgumentParser(
        description="Update config.yaml hash for integrity verification",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Update config.yaml hash
  python scripts/update_config_hash.py
  
  # Update a specific config file
  python scripts/update_config_hash.py --config path/to/config.yaml
  
  # Dry run (show what would be done without modifying)
  python scripts/update_config_hash.py --dry-run
  
  # Update default-config.yaml
  python scripts/update_config_hash.py --config default-config.yaml
  
How it works:
  The hash is calculated EXCLUDING the config_hash section itself.
  This solves the circular dependency problem where updating the hash
  would change the content being hashed. When verification occurs, the
  same exclusion happens, so the hashes will match.
        """
    )

    parser.add_argument(
        '--config',
        default='config.yaml',
        help='Path to config file (default: config.yaml)'
    )

    parser.add_argument(
        '--dry-run',
        action='store_true',
        help='Show what would be done without modifying the file'
    )

    args = parser.parse_args()

    print("=" * 70)
    print("  Config Hash Updater")
    print("=" * 70)

    update_config_hash(args.config, dry_run=args.dry_run)

    print("\n" + "=" * 70)


if __name__ == "__main__":
    main()

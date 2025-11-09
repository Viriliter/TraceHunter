# Detection Rules Enum - Usage Guide

## Overview
The `DetectionRule` enum provides a centralized, type-safe way to reference all ransomware detection rules across the project. This eliminates hardcoded strings and ensures consistency throughout the codebase.

## Location
```python
from backend.core.detection_rules import DetectionRule
```

## Enum Members

### Critical Rules

#### BLITZKRIEG_ENCRYPTION
- **Display Name**: "Blitzkrieg Encryption"
- **Description**: Catches ransomware that encrypts files as fast as possible with aggressive multi-threaded operations
- **Severity**: Critical
- **Score**: 100

#### DOUBLE_EXTORTION
- **Display Name**: "Double Extortion Fulfillment"
- **Description**: Detects data exfiltration before encryption - the double extortion tactic used by modern ransomware
- **Severity**: Critical
- **Score**: 100

### High Severity Rules

#### SILENT_PREPARATION
- **Display Name**: "Silent Preparation"
- **Description**: Detects disabling of system recovery mechanisms (shadow copies, backups) before encryption starts
- **Severity**: High
- **Score**: 50

#### BOOTSTRAP_DESTROY
- **Display Name**: "Bootstrap & Destroy"
- **Description**: Catches staged ransomware where a dropper launches the encryption payload
- **Severity**: High
- **Score**: 50

#### PROCESS_MASQUERADING
- **Display Name**: "Process Masquerading"
- **Description**: Catches ransomware mimicking legitimate system processes to evade detection
- **Severity**: High
- **Score**: 50

#### NETWORK_SPIDER
- **Display Name**: "Network Spider"
- **Description**: Catches ransomware attempting to encrypt network drives and shared resources
- **Severity**: High
- **Score**: 50

#### RANSOM_NOTE_DEPLOYMENT
- **Display Name**: "Ransom Note Deployment"
- **Description**: Detects creation of ransom note files across the system
- **Severity**: High
- **Score**: 50

#### WALLPAPER_CHANGE
- **Display Name**: "Wallpaper Change"
- **Description**: Catches ransomware changing desktop wallpaper to display ransom demands
- **Severity**: High
- **Score**: 50

### Medium-High Severity Rules

#### LOTL_RANSOMWARE
- **Display Name**: "Living Off the Land Ransomware"
- **Description**: Detects ransomware using built-in system tools (PowerShell, certutil, vssadmin) for malicious purposes
- **Severity**: Medium-High
- **Score**: 25

#### RECONNAISSANCE
- **Display Name**: "Reconnaissance before the Storm"
- **Description**: Detects file system enumeration and reconnaissance activities before encryption begins
- **Severity**: Medium
- **Score**: 25

### Medium Severity Rules

#### TIMESTOMPING
- **Display Name**: "Timestomping Indicator"
- **Description**: Detects file timestamp modification to hide tracks and evade detection
- **Severity**: Medium
- **Score**: 25

## Usage Examples

### Basic Usage

```python
from backend.core.detection_rules import DetectionRule

# Access rule name
rule_name = DetectionRule.BLITZKRIEG_ENCRYPTION.rule_name
# Returns: "Blitzkrieg Encryption"

# Access rule description
description = DetectionRule.BLITZKRIEG_ENCRYPTION.description
# Returns: "Catches ransomware that encrypts files as fast as possible..."

# String representation
print(DetectionRule.BLITZKRIEG_ENCRYPTION)
# Output: "Blitzkrieg Encryption"
```

### In Response Matrix (executor.py)

```python
from backend.core.detection_rules import DetectionRule as DetectionRuleEnum

response_matrix = {
    DetectionRuleEnum.BLITZKRIEG_ENCRYPTION.rule_name: ResponsePlan(
        primary_action="TERMINATE_PROCESS",
        secondary_action="HOST_ISOLATION",
        tertiary_action="MEMORY_DUMP",
        notes="No delay - maximum damage prevention"
    ),
    # ... other rules
}
```

### In Rule Weights (alert_handler.py)

```python
from backend.core.detection_rules import DetectionRule as DetectionRuleEnum

RULE_WEIGHTS = {
    DetectionRuleEnum.BLITZKRIEG_ENCRYPTION.rule_name: 100,
    DetectionRuleEnum.DOUBLE_EXTORTION.rule_name: 100,
    DetectionRuleEnum.SILENT_PREPARATION.rule_name: 50,
    # ... other rules
}
```

### Lookup Rule by Name

```python
from backend.core.detection_rules import DetectionRule

# Find rule by display name
try:
    rule = DetectionRule.from_name("Blitzkrieg Encryption")
    print(f"Found: {rule.name} - {rule.description}")
except ValueError:
    print("Rule not found")
```

### Get All Rule Names

```python
from backend.core.detection_rules import DetectionRule

# Get list of all rule display names
all_rules = DetectionRule.get_all_names()
print(all_rules)
# Output: ["Blitzkrieg Encryption", "Double Extortion Fulfillment", ...]
```

### Iterate Over All Rules

```python
from backend.core.detection_rules import DetectionRule

# Process all rules
for rule in DetectionRule:
    print(f"{rule.name}: {rule.rule_name}")
    print(f"  Description: {rule.description}")
    print()
```

## Benefits

1. **Type Safety**: IDE autocomplete and type checking prevent typos
2. **Centralized Definition**: Single source of truth for all rule names
3. **Documentation**: Each rule includes its description inline
4. **Maintainability**: Easy to add new rules or modify existing ones
5. **Consistency**: No more string mismatches across components
6. **Refactoring**: Safe to rename - compiler catches all usages

## Migration Guide

### Before (Hardcoded Strings)
```python
response_matrix = {
    "Blitzkrieg Encryption": ResponsePlan(...),  # Easy to mistype
    "Blitzkrieg Encrypion": ResponsePlan(...),   # Typo! Would fail silently
}
```

### After (Using Enum)
```python
from backend.core.detection_rules import DetectionRule as DetectionRuleEnum

response_matrix = {
    DetectionRuleEnum.BLITZKRIEG_ENCRYPTION.rule_name: ResponsePlan(...),
    # IDE catches typos immediately
}
```

## Components Using DetectionRule Enum

1. **backend/executor/executor.py**
   - Response matrix mapping
   - Action orchestration

2. **backend/controller/alert_handler.py**
   - Rule weight scoring
   - Severity calculation

3. **backend/controller/detection_engine.py** (to be updated)
   - Rule definitions
   - Alert generation

4. **backend/controller/response_orchestrator.py** (to be updated)
   - Response plan selection

## Adding New Rules

To add a new detection rule:

1. Add the enum member to `backend/core/detection_rules.py`:
```python
NEW_RULE = (
    "New Rule Name",
    "Detailed description of what this rule detects"
)
```

2. Update response matrix in `executor.py`
3. Update rule weights in `alert_handler.py`
4. Update detection logic in `detection_engine.py`

## Testing

```python
# Test enum access
from backend.core.detection_rules import DetectionRule

# Test all rules are accessible
assert DetectionRule.BLITZKRIEG_ENCRYPTION.rule_name == "Blitzkrieg Encryption"
assert DetectionRule.DOUBLE_EXTORTION.rule_name == "Double Extortion Fulfillment"

# Test lookup
rule = DetectionRule.from_name("Blitzkrieg Encryption")
assert rule == DetectionRule.BLITZKRIEG_ENCRYPTION

# Test iteration
all_rules = list(DetectionRule)
assert len(all_rules) == 11  # Current count
```

## Notes

- The enum is backward compatible - old string-based code will still work
- Prefer using enum values for new code
- Legacy string keys are maintained in alert_handler for backward compatibility
- Each rule has both a key (enum member name) and a display name (rule_name property)


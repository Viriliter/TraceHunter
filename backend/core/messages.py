from enum import Enum

class MessageType(Enum):
    UNKNOWN = "unknown"
    SUSPICIOUS_FILE_ENCRYPTION = "suspicious_file_encryption"
    HIGH_FILE_ENTROPY = "high_file_entropy"
    HIGH_IO_USAGE = "high_io_usage"
    TERMINATE_PROCESS = "terminate_process"
    SYSTEM_PERFORMANCE = "system_performance"

    @staticmethod
    def from_str(label: str) -> 'MessageType':
        for item in MessageType:
            if item.value == label:
                return item
        return MessageType.UNKNOWN

    def to_dict(self):
        return self.value

    def __str__(self):
        return self.value

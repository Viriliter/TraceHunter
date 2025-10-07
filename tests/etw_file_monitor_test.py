import sys
import time
import pywintrace
import threading
import psutil
import math
from collections import Counter
import ctypes
import winreg

# Kernel File provider GUID
# Get-NetEventProvider -ShowInstalled | Select-Object Name, Guid
KERNEL_PROCESS_GUID = pywintrace.GUID("{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}")
KERNEL_FILE_GUID = pywintrace.GUID("{EDD08927-9CC4-4E65-B970-C2560FB5C289}")

#import subprocess
#
#def get_provider_guids(target_names):
#    result = subprocess.run(["wevtutil", "gp"], capture_output=True, text=True)
#    providers = {}
#    for line in result.stdout.splitlines():
#        for name in target_names:
#            if name.lower() in line.lower():
#                parts = line.split()
#                if len(parts) >= 2:
#                    providers[name] = parts[-1]  # Last part is usually the GUID
#    return providers

def query_dos_device(drive_letter):
    buffer = ctypes.create_unicode_buffer(1024)
    result = ctypes.windll.kernel32.QueryDosDeviceW(f"{drive_letter}:", buffer, 1024)
    if result != 0:
        return buffer.value
    return None

def nt_to_dos_path(nt_path):
    for drive in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
        device_path = query_dos_device(drive)
        if device_path and nt_path.startswith(device_path):
            return nt_path.replace(device_path, f"{drive}:")
    return nt_path

def calculate_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counter = Counter(data)
    total = len(data)
    entropy = -sum((count / total) * math.log2(count / total) for count in counter.values())
    return round(entropy, 4)

def resolve_process_name(pid):
    try:
        return psutil.Process(pid).name()
    except Exception:
        return "Unknown"

def is_user_folder(path: str) -> bool:
    return path.lower().startswith("c:\\users\\")

"""
(21, {'EventHeader': {'Size': 88, 'HeaderType': 0, 'Flags': 576, 'EventProperty': 0, 'ThreadId': 16068, 'ProcessId': 15376, 'TimeStamp': 134042581324040553, 'ProviderId': '{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}', 'EventDescriptor': {'Id': 21, 'Version': 0, 'Channel': 16, 'Level': 4, 'Opcode': 0, 'Task': 18, 'Keyword': 9223372036854784000}, 'KernelTime': 148, 'UserTime': 71, 'ActivityId': '{00000000-0000-0000-0000-000000000000}'}, 'Task Name': 'THREADWORKONBEHALFUPDATE', 'OldWorkOnBehalfThreadID': '0', 'NewWorkOnBehalfThreadID': '26968', 'Description': ''})


(11, {'EventHeader': {'Size': 300, 'HeaderType': 0, 'Flags': 576, 'EventProperty': 0, 'ThreadId': 14436, 'ProcessId': 4, 'TimeStamp': 134043379266465355, 'ProviderId': '{EDD08927-9CC4-4E65-B970-C2560FB5C289}', 'EventDescriptor': {'Id': 11, 'Version': 0, 'Channel': 16, 'Level': 4, 'Opcode': 0, 'Task': 11, 'Keyword': 9223372036854775824}, 'KernelTime': 200, 'UserTime': 0, 'ActivityId': '{00000000-0000-0000-0000-000000000000}'}, 'Task Name': 'NAMEDELETE', 'FileKey': '0xFFFF8688BF48C170', 'FileName': '\\Device\\HarddiskVolume4\\U(10, {'EventHeader': {'Size': 334, 'HeaderType': 0, 'Flags': 576, 'EventProperty': 0, 'ThreadId': 5988, 'ProcessId': 16724, 'TimeStamp': 134043379311953286, 'ProviderId': '{EDD08927-9CC4-4E65-B970-C2560FB5C
"""

def callback(event):
    event_id, event_data = event  # Unpack the tuple
    #print(event)
    header = event_data.get("EventHeader", {})
    descriptor = header.get("EventDescriptor", {})
    task_name = event_data.get("Task Name", "Unknown")
    file_name = event_data.get("FileName", "Unknown")
    pid = header.get("ProcessId", "Unknown")
    tid = header.get("ThreadId", "Unknown")
    proc_name = resolve_process_name(pid)

    # Print based on event ID or task name
    if descriptor.get("Id") == 10 or task_name.upper() == "NAMECREATE":
        print(f"[CREATE] {file_name} by {proc_name} (PID {pid}, TID {tid})")
        entropy = calculate_entropy(file_name.encode('utf-8'))
        print(f"entropy:{entropy}")
        if entropy > 7.9:
            print("High-entropy file likely encrypted")
    elif descriptor.get("Id") == 11 or task_name.upper() == "NAMEDELETE":
        print(f"[DELETE] {file_name} by {proc_name} (PID {pid}, TID {tid})")
    elif descriptor.get("Id") == 12 or task_name.upper() == "NAMEMODIFY":
        print(f"[MODIFY] {file_name} by {proc_name} (PID {pid}, TID {tid})")
        entropy = calculate_entropy(file_name.encode('utf-8'))
        if entropy > 7.9:
            print("High-entropy file likely encrypted")
    else:
        print(f"[OTHER] Event ID {event_id} — Task: {task_name}")

def start_etw_monitor():
    #print("Querying ETW provider GUIDs...")
    #guids = get_provider_guids(["Microsoft-Windows-Kernel-File", "Microsoft-Windows-Kernel-Process"])
    #print("Querying ETW provider GUIDs...done")
    #if "Microsoft-Windows-Kernel-File" not in guids:
    #    print("[ERROR] Required ETW provider 'Microsoft-Windows-Kernel-File' not found.")
    #    print(guids)
    #    sys.exit(1)

    providers = [pywintrace.ProviderInfo("Microsoft-Windows-Kernel-File", KERNEL_FILE_GUID, any_keywords=0x10, level=5)]
    job = pywintrace.ETW(providers=providers, event_callback=callback)
    job.start()
    return job

if __name__ == "__main__":
    print("Starting ETW file write monitor...")
    job = start_etw_monitor()

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("Stopping ETW monitor...")
        job.stop()

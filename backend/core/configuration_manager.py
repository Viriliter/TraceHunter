import threading


class ConfigurationManager:
    __instance = None
    __lock = threading.Lock()

    WHITE_LIST_PROCESSES = [
        "pycharm64.exe"
    ]

    WHITE_LIST_DIRS = [
        "C:\\Users\\MSI\\AppData\\",
        "C:\\Program Files\\WindowsApps\\",
        "C:\\Users\\MSI\\OneDrive\\",
        "C:\\ProgramData\\",
        "C:\\Device\\"
    ]

    def __new__(cls):
        if cls.__instance is None:
            with cls.__lock:
                if cls.__instance is None:
                    cls.__instance = super(ConfigurationManager, cls).__new__(cls)
        return cls.__instance

    def __init__(self):
        pass

    def set(self, key, value):
        self.config[key] = value

    def get(self, key, default=None):
        return self.config.get(key, default)
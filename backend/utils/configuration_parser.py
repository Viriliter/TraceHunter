import configparser
import threading
from pathlib import Path
from typing import Optional

from backend.core.exceptions import THROW_EXCEPTION, ConfigLoadError


class ConfigurationParser:
    _instance: Optional['ConfigurationParser'] = None
    _lock = threading.RLock()

    def __init__(self, path: str) -> None:
        self._path = Path(path)
        self._load()
        self._hlock = threading.RLock()

    @classmethod
    def get(cls) -> 'ConfigurationParser':
        if cls._instance is None:
            with cls._lock:
                if cls._instance is None:
                    cls._instance = ConfigurationParser()
        return cls._instance

    def _load(self):
        ext = self._path.suffix.lower()
        if ext == '.ini':
            self._load_ini()
        else:
            THROW_EXCEPTION(ConfigLoadError("Unsupported config format"))

    def _load_ini(self):
        parser = configparser.ConfigParser()
        parser.read(self._path)
        data = {section: dict(parser.items(section)) for section in parser.sections()}
        self._assign(data)

    def _assign(self, data):
        for section, values in data.items():
            setattr(self, section, type('Section', (), values))



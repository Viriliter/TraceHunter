import threading
import uuid

class SessionManager:
    __instance = None
    __lock = threading.Lock()

    def __new__(cls):
        if cls.__instance is None:
            with cls.__lock:
                if cls.__instance is None:
                    cls.__instance = super(SessionManager, cls).__new__(cls)
                    cls.__instance._initialized = False
        return cls.__instance

    def __init__(self):
        if getattr(self, "_initialized", False):
            return  # Prevent re-initialization

        self.session_id = str(uuid.uuid4())
        self._initialized = True

    @classmethod
    def get(cls) -> 'SessionManager':
        """
        Get the singleton instance of SessionManager.
        Returns:
            The singleton SessionManager instance
        """
        return cls()

    def get_session_id(self):
        return self.session_id

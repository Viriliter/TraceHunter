from backend.core.message_broker import MessageBroker

class BaseTask():
    task_name = "BaseTask"

    def __init__(self, broker: MessageBroker):
        super().__init__()
        self._broker = broker

    async def run(self) -> None:
        ...

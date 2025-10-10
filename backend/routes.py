from flask import Blueprint, render_template, jsonify, Flask, make_response

from backend.core.channel import Channel
from backend.core.event import EventType
from backend.core.message_broker import MessageBroker

# Create blueprint
main_bp = Blueprint("main", __name__)

alerts_store = []  # Could be updated via Redis events

@main_bp.route("/")
def index():
    """Home page"""
    return make_response(render_template("index.html"))

@main_bp.route("/alerts")
def alerts():
    """Return last 20 alerts as JSON"""
    return jsonify(alerts_store)

def register_routes(app: Flask, broker: MessageBroker):
    """Register blueprint and start listening to Redis alerts"""
    app.register_blueprint(main_bp)

    # Background task to update alerts_store
    import threading
    import asyncio

    def update_alerts():
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)

        async def listen_alerts():
            async for event in broker.subscribe(Channel.MONITOR):
                if event.get_type() == EventType.ALERT:
                    alerts_store.append(str(event))
                    if len(alerts_store) > 20:
                        alerts_store.pop(0)

        loop.run_until_complete(listen_alerts())

    thread = threading.Thread(target=update_alerts, daemon=True)
    thread.start()

from flask import Flask, Blueprint

from flask_socketio import SocketIO

from backend.core.notification_handler import NotificationHandler

from .alerts import bp as alerts_bp
from .browse import bp as browse_bp
from .config import bp as config_bp
from .indexing import bp as indexing_bp
from .monitors import bp as monitors_bp
from .performance import bp as performance_bp
from .process_tree import bp as process_tree_bp
from .stats import bp as stats_bp
from .validate import bp as validate_bp
from .version import bp as version_bp
from .whitelist import bp as whitelist_bp

# Create blueprint
main_bp = Blueprint("main", __name__)

ALERTS_STORE = []  # Could be updated via Redis events
MONITOR_STATS = {}  # Store monitor statistics
PERFORMANCE_DATA = {}  # Store latest performance metrics

def register_routes(app: Flask):
    app.register_blueprint(alerts_bp)
    app.register_blueprint(browse_bp)
    app.register_blueprint(config_bp)
    app.register_blueprint(indexing_bp)
    app.register_blueprint(monitors_bp)
    app.register_blueprint(performance_bp)
    app.register_blueprint(process_tree_bp)
    app.register_blueprint(stats_bp)
    app.register_blueprint(validate_bp)
    app.register_blueprint(version_bp)
    app.register_blueprint(whitelist_bp)

def register_websockets(socketio: SocketIO, notification_service: NotificationHandler):
    @socketio.on("connect")
    def ws_connect():
        notification_service.ws_connect()

    @socketio.on("request_initial_data")
    def ws_initial():
        notification_service.ws_connect()  # reuse same method

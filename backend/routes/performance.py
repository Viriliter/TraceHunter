from flask import Blueprint, jsonify

from backend.core.redis_state_manager import RedisStateManager

bp = Blueprint("performance", __name__)

@bp.route("/api/performance", methods=["GET"])
def get_performance():
    perf_data = RedisStateManager.get().get_value("performance:data")
    return jsonify(perf_data if perf_data else {
        "cpu": {"usage": 0, "cores": 0},
        "memory": {"used": 0, "total": 0, "percentage": 0},
        "disk": {"read": 0, "write": 0, "usage": 0},
        "network": {"sent": 0, "received": 0, "bandwidth": 0},
        "timestamp": ""
    })
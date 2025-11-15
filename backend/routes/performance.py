from flask import Blueprint, jsonify

from backend.core.shared_state import SHARED_STATE

bp = Blueprint("performance", __name__)

@bp.route("/api/performance", methods=["GET"])
def get_performance():
    return jsonify(SHARED_STATE.performance_data if SHARED_STATE.performance_data else {
        "cpu": {"usage": 0, "cores": 0},
        "memory": {"used": 0, "total": 0, "percentage": 0},
        "disk": {"read": 0, "write": 0, "usage": 0},
        "network": {"sent": 0, "received": 0, "bandwidth": 0},
        "timestamp": ""
    })
from flask import Blueprint, jsonify

from backend.core.shared_state import SHARED_STATE

bp = Blueprint("stats", __name__)


@bp.route("/api/stats", methods=["GET"])
def get_stats():
    stats = {
        "total_alerts": len(SHARED_STATE.alerts_store),
        "critical_alerts": sum(1 for a in SHARED_STATE.alerts_store if a.get("severity", "").lower() in ["critical", "high"]),
        "active_monitors": sum(1 for m in SHARED_STATE.monitor_stats.values() if m.get("status") == "active"),
        "threats_blocked": len([a for a in SHARED_STATE.alerts_store if "blocked" in str(a).lower()])
    }
    return jsonify(stats)

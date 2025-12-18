from flask import Blueprint, jsonify

from backend.core.redis_state_manager import RedisStateManager

bp = Blueprint("stats", __name__)


@bp.route("/api/stats", methods=["GET"])
def get_stats():
    alerts = RedisStateManager.get().get_list("alerts:store")
    monitors = RedisStateManager.get().get_hash("monitors:stats")

    stats = {
        "total_alerts": len(alerts),
        "critical_alerts": sum(1 for a in alerts if a.get("severity", "").lower() in ["critical", "high"]),
        "active_monitors": sum(1 for m in monitors.values() if m.get("status") == "active"),
        "threats_blocked": len([a for a in alerts if "blocked" in str(a).lower()])
    }
    return jsonify(stats)

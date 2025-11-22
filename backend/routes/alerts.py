from flask import Blueprint, jsonify, request

from backend.utils.logging import LogManager
from backend.core.shared_state import SHARED_STATE

bp = Blueprint("alerts", __name__, url_prefix="/api")


@bp.route("/alerts", methods=["GET"])
def alerts():
    return jsonify(SHARED_STATE.alerts_store)


@bp.route("/alerts/dismiss", methods=["POST"])
def dismiss_alert():
    """
    Dismiss an alert: remember the involved PID and/or executable path in memory
    so the detection engine will ignore future events from them.

    Expected JSON body example:
    {
      "pid": 1234,
      "process_id": 1234,         # alternative key
      "path": "C:/path/app.exe",
      "process_path": "C:/path/app.exe"  # alternative key
    }
    """
    try:
        data = request.get_json(silent=True) or {}
        pid = data.get("pid") if data.get("pid") is not None else data.get("process_id")
        path = data.get("path") if data.get("path") else data.get("process_path")

        # Update shared dismissed state (both if provided)
        SHARED_STATE.dismiss_process(pid=pid, process_path=path)
        LogManager.get().trace(f"Dismissed alert for PID: {pid}, Path: {path}", source="alerts.dismiss_alert")

        return jsonify({
            "success": True,
            "dismissed": SHARED_STATE.get_dismissed()
        })
    except Exception as e:
        LogManager.get().exception(f"Failed to dismiss alert {str(e)}", source="alerts.dismiss_alert")

        return jsonify({
            "success": False,
            "error": str(e)
        }), 400

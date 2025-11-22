from flask import Blueprint, jsonify, request

from backend.utils.logging import LogManager
from backend.core.shared_state import SHARED_STATE
from backend.executor.actions import QuarantineManager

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


@bp.route("/alerts/quarantine", methods=["POST"])
def quarantine_process():
    """
    Quarantine a malicious process executable by PID or path.

    Expected JSON body example:
    {
      "pid": 1234,
      "process_id": 1234,          # alternative key
      "path": "C:/path/app.exe",
      "process_path": "C:/path/app.exe",  # alternative key
      "process_name": "app.exe",  # optional
      "reason": "User initiated quarantine from alert"
    }
    """
    try:
        data = request.get_json(silent=True) or {}
        pid = data.get("pid") if data.get("pid") is not None else data.get("process_id")
        process_name = data.get("process_name")
        path = data.get("path") if data.get("path") else data.get("process_path")

        qm = QuarantineManager()
        result, status = qm.quarantine_process(pid=pid, path=path, process_name=process_name)
        return jsonify(result), status

    except Exception as e:
        LogManager.get().exception(f"Failed to quarantine process: {e}", source="alerts.quarantine")
        return jsonify({"success": False, "error": str(e)}), 500

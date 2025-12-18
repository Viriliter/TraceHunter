from datetime import datetime

from flask import Blueprint, jsonify

from backend.core.session_manager import SessionManager
from backend.utils.utility import LogManager

bp = Blueprint("process_tree", __name__)


@bp.route("/api/process-tree", methods=["GET"])
def get_process_tree():
    try:
        session_manager = SessionManager.get()
        detection_engine = session_manager.get_task("DetectionEngine")
        if detection_engine and hasattr(detection_engine, 'process_tree'):
            tree_dict = detection_engine.process_tree.to_dict(include_events=False)
            return jsonify(tree_dict)
        return jsonify({
            "error": "Detection engine not available",
            "metadata": {
                "total_processes": 0,
                "orphaned_processes": 0,
                "timestamp": datetime.now().isoformat()
            },
            "statistics": {
                "total_processes": 0,
                "root_processes": 0,
                "orphaned_processes": 0,
                "threat_distribution": {"Low": 0, "Medium": 0, "High": 0, "Critical": 0}
            },
            "processes": {},
            "orphaned_pids": []
        })
    except Exception as e:
        LogManager().error(f"Error fetching process tree: {e}")
        return jsonify({
            "error": str(e),
            "metadata": {"total_processes": 0, "orphaned_processes": 0, "timestamp": datetime.now().isoformat()},
            "statistics": {"total_processes": 0, "root_processes": 0, "orphaned_processes": 0, "threat_distribution": {"Low": 0, "Medium": 0, "High": 0, "Critical": 0}},
            "processes": {},
            "orphaned_pids": []
        })

import os

from flask import Blueprint, jsonify
from backend.core.configuration_manager import ConfigurationManager
from backend.utils.logging import LogManager
from backend.utils.utility import success_dict, error_dict

bp = Blueprint("whitelist", __name__)


@bp.route("/api/whitelist/processes", methods=["GET"])
def get_whitelisted_processes():
    try:
        config = ConfigurationManager.get(); processes = config.get_whitelisted_processes_details()
        return jsonify(success_dict(processes=processes))
    except Exception as e:
        LogManager().error(f"Error fetching whitelisted processes: {e}")
        return jsonify(error_dict(str(e))), 500


@bp.route("/api/whitelist/process", methods=["POST"])
def add_process_to_whitelist():
    try:
        from flask import request
        data = request.get_json()
        if not data:
            return jsonify(error_dict("No data provided")), 400
        process_path = data.get('path', '')
        if not process_path:
            return jsonify(error_dict("Process path is required")), 400
        process_name = os.path.basename(process_path)
        config = ConfigurationManager.get()
        success = config.add_process_to_whitelist(process_name, process_path, save=True)
        if success:
            processes = config.get_whitelisted_processes_details()
            added_process = next((proc for proc in processes if proc.get("name") == process_name), None)
            return jsonify(success_dict(message=f"Process {process_name} added to whitelist with SHA256 hash", process=added_process))
        return jsonify(error_dict("Failed to add process to whitelist")), 500
    except Exception as e:
        LogManager().error(f"Error adding process to whitelist: {e}")
        import traceback; LogManager().error(f"Traceback: {traceback.format_exc()}")
        return jsonify(error_dict(str(e))), 500


@bp.route("/api/whitelist/process/<process_name>", methods=["DELETE"])
def remove_process_from_whitelist(process_name):
    try:
        config = ConfigurationManager.get()
        success = config.remove_process_from_whitelist(process_name, save=True)
        if success:
            return jsonify(success_dict(message=f"Process {process_name} removed from whitelist"))
        return jsonify(error_dict("Process not found in whitelist")), 404
    except Exception as e:
        LogManager().error(f"Error removing process from whitelist: {e}")
        return jsonify(error_dict(str(e))), 500

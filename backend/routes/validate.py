from flask import Blueprint, jsonify
from backend.utils.utility import LogManager, success_dict, error_dict
from backend.core.config_validator import ConfigValidator

bp = Blueprint("validate", __name__)


@bp.route("/api/validate/whitelist", methods=["POST"])
def validate_whitelist():
    try:
        from flask import request
        data = request.get_json()
        processes = data.get('processes', [])
        directories = data.get('directories', [])
        validation_results = ConfigValidator.validate_whitelist(processes, directories)
        return jsonify(success_dict(validation=validation_results))
    except Exception as e:
        LogManager().error(f"Error validating whitelist: {e}")
        return jsonify(error_dict(str(e))), 500

@bp.route("/api/validate/path", methods=["POST"])
def validate_path():
    try:
        from flask import request
        data = request.get_json()
        path = data.get('path', '')
        path_type = data.get('type', 'file')
        if path_type == 'process':
            is_valid, message, metadata = ConfigValidator.validate_process_path(path)
        elif path_type == 'directory':
            is_valid, message, metadata = ConfigValidator.validate_directory_path(path)
        else:
            exists, normalized, metadata = ConfigValidator.validate_path(path)
            is_valid = exists; message = "Path exists" if exists else "Path not found"
        return jsonify(success_dict(valid=is_valid, message=message, metadata=metadata))
    except Exception as e:
        LogManager().error(f"Error validating path: {e}")
        return jsonify(error_dict(str(e))), 500

from flask import Blueprint, jsonify

from backend.core.configuration_manager import ConfigurationManager
from backend.core.config_validator import ConfigValidator
from backend.utils.logging import LogManager
from backend.utils.utility import load_default_config, success_dict, error_dict, reset_config_to_defaults, apply_config_updates

bp = Blueprint("config", __name__)


@bp.route("/api/config", methods=["GET"])
def get_config():
    try:
        config = ConfigurationManager.get()
        return jsonify(success_dict(config=config.get_all()))
    except Exception as e:
        LogManager().error(f"Error fetching configuration: {e}")
        return jsonify(error_dict(str(e))), 500


@bp.route("/api/config/defaults", methods=["GET"])
def get_default_config():
    defaults = load_default_config()
    if defaults is None:
        return jsonify(error_dict("Failed to load default configuration file")), 500
    return jsonify(success_dict(defaults=defaults))


@bp.route("/api/config/constraints", methods=["GET"])
def get_config_constraints():
    try:
        constraints = ConfigValidator.get_parameter_constraints()
        return jsonify(success_dict(constraints=constraints))
    except Exception as e:
        LogManager().error(f"Error fetching config constraints: {e}")
        return jsonify(error_dict(str(e))), 500


@bp.route("/api/config/reset", methods=["POST"])
def reset_config():
    try:
        config = ConfigurationManager.get()
        success, err = reset_config_to_defaults(config)
        if success:
            LogManager().info("Configuration reset to defaults")
            return jsonify(success_dict(message="Configuration reset to defaults successfully"))
        return jsonify(error_dict(err or "Failed to reset configuration")), 500
    except Exception as e:
        LogManager().error(f"Error resetting configuration: {e}")
        return jsonify(error_dict(str(e))), 500


@bp.route("/api/config", methods=["PUT"])
def update_config():
    try:
        from flask import request
        data = request.get_json()
        if not data:
            return jsonify(error_dict("No data provided")), 400
        is_valid, validation_errors = ConfigValidator.validate_config(data)
        if not is_valid:
            return jsonify(error_dict("Configuration validation failed", validation_errors=validation_errors)), 400
        config = ConfigurationManager.get()
        if apply_config_updates(config, data, save=True):
            LogManager().info("Configuration updated successfully")
            return jsonify(success_dict(message="Configuration updated successfully"))
        return jsonify(error_dict("Failed to save configuration")), 500
    except Exception as e:
        LogManager().error(f"Error updating configuration: {e}")
        return jsonify(error_dict(str(e))), 500

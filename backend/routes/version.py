from flask import Blueprint, jsonify
from backend.utils.utility import LogManager, success_dict, error_dict
from backend.version import get_version_info, get_credits

bp = Blueprint("version", __name__)


@bp.route("/api/version", methods=["GET"])
def get_version_endpoint():
    try:
        version_info = get_version_info(); _credits = get_credits()
        return jsonify(success_dict(version=version_info, credits=_credits))
    except Exception as e:
        LogManager().error(f"Error fetching version information: {e}")
        return jsonify(error_dict(str(e))), 500

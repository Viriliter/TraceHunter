from flask import Blueprint, jsonify

from backend.core.shared_state import SHARED_STATE

bp = Blueprint("alerts", __name__)


@bp.route("/alerts", methods=["GET"])
def alerts():
    return jsonify(SHARED_STATE.alerts_store)

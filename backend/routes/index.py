from flask import Blueprint
from flask import render_template, make_response


bp = Blueprint("stats", __name__)


@bp.route("/", methods=["GET"])
def index():
    return make_response(render_template("index.html"))

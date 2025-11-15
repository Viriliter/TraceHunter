from flask import Blueprint, jsonify

from backend.core.system_indexer import SystemIndexer
from backend.utils.logging import LogManager
from backend.utils.utility import success_dict, error_dict

bp = Blueprint("indexing", __name__)


@bp.route("/api/indexing/status", methods=["GET"])
def get_indexing_status():
    try:
        indexer = SystemIndexer.get()
        detailed_progress = indexer.get_detailed_progress()

        return jsonify(success_dict(
            indexing=indexer.is_indexing(),
            complete=indexer.is_complete(),
            progress=detailed_progress['progress'],
            current_operation=detailed_progress['operation'],
            step=detailed_progress['step'],
            current_file=detailed_progress['current_file'],
            stats={
                'total_executables': detailed_progress['total_executables'],
                'hashed_executables': detailed_progress['hashed_executables'],
                'total_folders': detailed_progress['total_folders']
            },
            needs_indexing=indexer.needs_indexing(),
            index_counts={
                "processes": indexer.get_indexed_count("processes"),
                "executables": indexer.get_indexed_count("executables"),
                "folders": indexer.get_indexed_count("folders")
            }
        ))
    except Exception as e:
        LogManager().error(f"Error fetching indexing status: {e}")
        return jsonify(error_dict(str(e))), 500


@bp.route("/api/indexing/start", methods=["POST"])
def start_indexing():
    try:
        indexer = SystemIndexer.get()
        from threading import Thread
        def run_indexer():
            try: indexer.run()
            except Exception as e: LogManager().error(f"Error in indexing thread: {e}")
        thread = Thread(target=run_indexer, daemon=True); thread.start()
        return jsonify(success_dict(message="Indexing started"))
    except Exception as e:
        LogManager().error(f"Error starting indexing: {e}")
        return jsonify(error_dict(str(e))), 500


@bp.route("/api/indexing/stop", methods=["POST"])
def stop_indexing():
    try:
        indexer = SystemIndexer.get(); indexer.stop()
        return jsonify(success_dict(message="Indexing stopped"))
    except Exception as e:
        LogManager().error(f"Error stopping indexing: {e}")
        return jsonify(error_dict(str(e))), 500

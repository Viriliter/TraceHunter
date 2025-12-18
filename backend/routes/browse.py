import os

from flask import Blueprint, jsonify

from backend.utils.logging import LogManager
from backend.utils.utility import success_dict, error_dict

bp = Blueprint("browse", __name__)


@bp.route("/api/browse/directory", methods=["POST"])
def browse_directory():
    try:
        from flask import request
        data = request.get_json() or {}
        current_path = data.get('path', '')
        if not current_path:
            if os.name == 'nt':
                try:
                    import winreg
                    key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, r'Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders')
                    documents_path = winreg.QueryValueEx(key, 'Personal')[0]; winreg.CloseKey(key)
                    if os.path.exists(documents_path) and os.path.isdir(documents_path):
                        current_path = documents_path
                    else: raise ValueError("Documents path from registry is invalid")
                except Exception as reg_error:
                    LogManager().trace(f"Could not read Documents path from registry: {reg_error}")
                    try:
                        user_profile = os.environ.get('USERPROFILE')
                        if user_profile:
                            docs = os.path.join(user_profile, 'Documents')
                            current_path = docs if (os.path.exists(docs) and os.path.isdir(docs)) else user_profile
                        else:
                            current_path = os.path.expanduser('~')
                    except Exception as env_error:
                        LogManager().trace(f"Could not get user profile from environment: {env_error}")
                        current_path = os.path.expanduser('~')
            else:
                docs = os.path.join(os.path.expanduser('~'), 'Documents')
                current_path = docs if os.path.exists(docs) else os.path.expanduser('~')
        else:
            current_path = os.path.expanduser(current_path)
        if not os.path.isabs(current_path):
            current_path = os.path.abspath(current_path)
        if not os.path.exists(current_path) or not os.path.isdir(current_path):
            LogManager().warning(f"Browse directory: Invalid path '{current_path}', using safe default")
            current_path = 'C:\\' if os.name == 'nt' else '/'
        if not os.path.exists(current_path):
            LogManager().error(f"Browse directory: Path does not exist: {current_path}")
            return jsonify(error_dict(f"Path does not exist: {current_path}")), 400
        if os.path.isfile(current_path):
            current_path = os.path.dirname(current_path)
        try:
            entries = []
            with os.scandir(current_path) as it:
                for entry in it:
                    try:
                        entries.append({'name': entry.name, 'path': entry.path, 'is_directory': entry.is_dir(follow_symlinks=False), 'is_file': entry.is_file(follow_symlinks=False)})
                    except (PermissionError, OSError):
                        continue
            entries.sort(key=lambda x: (not x['is_directory'], x['name'].lower()))
            parent_path = os.path.dirname(current_path) if current_path != os.path.dirname(current_path) else None
            return jsonify(success_dict(current_path=current_path, parent_path=parent_path, entries=entries))
        except PermissionError:
            LogManager().warning(f"Browse directory: Permission denied for path: {current_path}")
            return jsonify(error_dict("Permission denied")), 403
    except Exception as e:
        LogManager().error(f"Error browsing directory: {e}")
        import traceback; LogManager().error(f"Traceback: {traceback.format_exc()}")
        return jsonify(error_dict(str(e))), 500

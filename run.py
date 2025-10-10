#!/usr/bin/env python3
"""
RansomwareDetector - Main entry point for the Flask backend server.
"""

import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from backend import create_app, LogManager

# Get connection parameters from the environment
BACKEND_HOST = os.environ.get('BACKEND_HOST', '0.0.0.0')
BACKEND_PORT = int(os.environ.get('BACKEND_PORT', '4100'))

# Flask CLI için app nesnesini expose et
app = create_app()

def main():
    LogManager.get().info(
        f"Launching Flask server at {BACKEND_HOST}:{BACKEND_PORT} ...",
        source="SYSTEM"
    )
    app.run(host=BACKEND_HOST, port=BACKEND_PORT, debug=True, use_reloader=False)

if __name__ == "__main__":
    main()

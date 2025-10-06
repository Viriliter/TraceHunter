#!/usr/bin/env python3
"""
RansomwareDetector - Ana başlatma dosyası
Bu dosya uygulamayı kök dizinden başlatır ve tüm modüllerin doğru import edilmesini sağlar.
"""

import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from backend import create_app, LogManager


def main():
    app = create_app()
    LogManager.get().info("Launching Flask server at http://127.0.0.1:5000 ...", source="SYSTEM")
    app.run(host="0.0.0.0", port=5000, debug=True, use_reloader=False)


if __name__ == "__main__":
    main()

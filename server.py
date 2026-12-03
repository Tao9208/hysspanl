#!/usr/bin/env python3
"""SecPanel 入口：python3 server.py  （零依赖，Python >= 3.9）"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from secpanel import app  # noqa: E402

if __name__ == "__main__":
    app.main()

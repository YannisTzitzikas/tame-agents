#!/usr/bin/env python3
"""Start the demo GUI with the Python engine and open it in the browser.

    python demo_app.py                 # http://localhost:8765/
    python demo_app.py --port 9000 --scenario governance-attacks --no-browser
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from demoapp.__main__ import main  # noqa: E402

if __name__ == "__main__":
    main()

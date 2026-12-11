"""Start the demo app:  python -m demoapp [--port 8765] [--scenario ID] [--no-browser]"""
from __future__ import annotations

import argparse
import webbrowser

from .server import serve


def main() -> None:
    ap = argparse.ArgumentParser(description="TAME demo app (Python engine)")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--scenario", default=None, help="scenario id to start with")
    ap.add_argument("--no-browser", action="store_true")
    a = ap.parse_args()
    httpd = serve(a.port, a.scenario)
    url = f"http://localhost:{a.port}/"
    print(f"TAME demo app (Python engine) at {url}   (Ctrl+C to stop)")
    if not a.no_browser:
        webbrowser.open(url)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()

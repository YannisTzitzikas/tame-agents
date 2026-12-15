"""A small HTTP server (standard library only) for the demo GUI.

The GUI (demoapp/web) is the same for the Python and the Java engines; both serve it and
answer the same JSON API:

  GET  /api/state                         the whole system, see Session.snapshot()
  POST /api/reset    {"scenario": id}     start a scenario (or "free" for free play)
  POST /api/step                          run the next step of the scenario
  POST /api/run                           run all remaining steps
  POST /api/propose  {"raw": text}        act as the LLM
  POST /api/approve  {"request", "approver"}   act as a human approver
  POST /api/tick     {"minutes": n}       let time pass
  POST /api/suspend  {"operator": id}     act as an operator
  GET  /api/queries                       the prepared SPARQL queries (demoapp/queries)
  GET  /api/crm                           the session's log as CIDOC CRM Turtle
  POST /api/sparql   {"query": text}      run a read-only SPARQL query on that export

Every POST except /api/sparql answers with the new state. The server is for local demonstration only: it binds
to localhost and holds one session.
"""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import engine
from .engine import WEB_DIR, Session, load_scenario, scenario_index

_TYPES = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8",
          ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml"}


class App:
    def __init__(self, scenario_id: str | None = None):
        self.lock = threading.Lock()
        first = scenario_id or scenario_index()[0]["id"]
        self.session = self._new(first)

    @staticmethod
    def _new(sid: str) -> Session:
        return Session(None if sid == "free" else load_scenario(sid))

    def handle(self, method: str, path: str, body: dict) -> dict:
        with self.lock:
            s = self.session
            if method == "GET" and path == "/api/state":
                return s.snapshot()
            if method == "GET" and path == "/api/queries":
                return {"queries": engine.query_index()}
            if method == "GET" and path == "/api/crm":
                return s.crm()
            if method == "POST" and path == "/api/sparql":
                return s.sparql(str(body.get("query", "")))
            if method != "POST":
                raise KeyError(path)
            if path == "/api/reset":
                self.session = s = self._new(body.get("scenario") or s.scenario["id"])
            elif path == "/api/step":
                s.step()
            elif path == "/api/run":
                s.run_all()
            elif path == "/api/propose":
                s.free("propose", {"raw": str(body.get("raw", ""))})
            elif path == "/api/approve":
                s.free("approve", {"request": body["request"], "approver": body["approver"]})
            elif path == "/api/tick":
                s.free("tick", {"minutes": int(body.get("minutes", 60))})
            elif path == "/api/suspend":
                s.free("suspend", {"operator": body.get("operator", "Operator-Anna")})
            else:
                raise KeyError(path)
            return s.snapshot()


def make_handler(app: App):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):          # keep the console quiet
            pass

        def _send(self, code: int, data: bytes, ctype: str) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def _json(self, code: int, obj) -> None:
            self._send(code, json.dumps(obj, default=str).encode(), "application/json")

        def _api(self, method: str) -> None:
            try:
                n = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(n) or b"{}") if n else {}
                self._json(200, app.handle(method, self.path, body))
            except KeyError as e:
                self._json(404 if method == "GET" else 400, {"error": f"unknown or missing: {e}"})
            except Exception as e:                 # bad input from the GUI user
                self._json(400, {"error": f"{type(e).__name__}: {e}"})

        def do_GET(self):
            if self.path.startswith("/api/"):
                return self._api("GET")
            name = "index.html" if self.path in ("/", "") else self.path.lstrip("/")
            f = (WEB_DIR / name).resolve()
            if WEB_DIR.resolve() not in f.parents or not f.is_file():
                return self._send(404, b"not found", "text/plain")
            self._send(200, f.read_bytes(), _TYPES.get(f.suffix, "application/octet-stream"))

        def do_POST(self):
            self._api("POST")

    return Handler


def serve(port: int = 8765, scenario: str | None = None) -> ThreadingHTTPServer:
    return ThreadingHTTPServer(("127.0.0.1", port), make_handler(App(scenario)))

"""The demo app: the shared scenario scripts give the expected outcomes (as in Java, DemoAppTest)."""
import json
import threading
import urllib.request

import pytest

from demoapp.engine import Session, load_scenario, scenario_index
from demoapp.server import App, serve

SCENARIOS = scenario_index()


@pytest.mark.parametrize("sc", SCENARIOS, ids=[s["id"] for s in SCENARIOS])
def test_every_scenario_step_has_its_expected_outcome(sc):
    s = Session(sc)
    s.run_all()
    assert len(s.history) == len(sc["steps"])
    for r in s.history:
        assert r["ok"] is not False, f'step {r["index"]}: expected {r["expect"]}, got {r["outcome"]}'
        if r["do"] in ("propose", "retry"):
            assert r["expect"] is not None, "proposal steps state their expected verdict"
    snap = s.snapshot()
    assert snap["log"]["valid"]
    json.dumps(snap)                                   # the GUI can receive it


def test_trace_shows_how_each_contract_judged():
    s = Session(load_scenario("worked-example"))
    s.step()
    s.step()                                           # 4,800 EUR: escalated by N1
    trace = {r["contract"]: r for r in s.history[1]["trace"]}
    assert trace["C-Proc-17"]["outcome"] == "blocks"
    assert trace["C-Proc-17"]["covered_by"] is None
    assert trace["C-Proc-17"]["permissions"] == ["N1"]
    assert trace["C-DataOwner"]["judges"] is False


def test_trace_hook_does_not_change_decisions():
    """The display trace is off by default and only records: the same proposals, same verdicts."""
    from demoapp.engine import raw_of
    s = Session(load_scenario("worked-example"))
    w = s.w
    assert w.monitor.trace_sink is None
    for sc in SCENARIOS:
        for st in sc["steps"]:
            if st["do"] != "propose":
                continue
            p = w.parse(raw_of(st))
            term = w.typed("ProcurementBot-17", p[0], p[1]) if p[0] else None
            plain = w.monitor.decide(term, w.dyn)
            w.monitor.trace_sink = []
            traced = w.monitor.decide(term, w.dyn)
            sink, w.monitor.trace_sink = w.monitor.trace_sink, None
            assert plain == traced and len(sink) == 1 and sink[0]["verdict"] == plain.verdict.value


def test_api_routes_free_play():
    app = App("free")
    raw = '{"tool":"bank.transfer","args":{"amount":9000,"iban":"DE89SOUTH001"}}'
    st = app.handle("POST", "/api/propose", {"raw": raw})
    assert len(st["requests"]) == 1
    app.handle("POST", "/api/approve", {"request": st["requests"][0]["id"], "approver": "Head-of-Purchasing"})
    st = app.handle("POST", "/api/propose", {"raw": raw})
    assert st["history"][-1]["outcome"] == "Allow"
    st = app.handle("POST", "/api/reset", {"scenario": "sub-agents"})
    assert st["scenario"]["id"] == "sub-agents" and st["engine"] == "Python"


def test_http_server_serves_gui_and_api():
    httpd = serve(0)
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    try:
        page = urllib.request.urlopen(f"http://127.0.0.1:{port}/").read().decode()
        assert "TAME demo" in page
        req = urllib.request.Request(f"http://127.0.0.1:{port}/api/step", data=b"{}", method="POST",
                                     headers={"Content-Type": "application/json"})
        st = json.loads(urllib.request.urlopen(req).read())
        assert st["scenario"]["position"] == 1
        with pytest.raises(urllib.error.HTTPError):
            urllib.request.urlopen(f"http://127.0.0.1:{port}/../acgov/monitor.py")
    finally:
        httpd.shutdown()

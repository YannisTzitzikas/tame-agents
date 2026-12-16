"""The demo app: the shared scenario scripts give the expected outcomes (as in Java, DemoAppTest)."""
import json
import re
import threading
import urllib.request
from html import unescape

import pytest

from demoapp.engine import WEB_DIR, Session, load_scenario, query_index, scenario_index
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


# ---------------------------------------------------------------- audit as data (SPARQL)
def _rows(s: Session, qid: str) -> list:
    q = next(x for x in query_index() if x["id"] == qid)["query"]
    return s.sparql(q)["rows"]


def test_audit_queries_answer_who_allowed_what():
    s = Session(load_scenario("worked-example"))
    s.run_all()
    why = _rows(s, "why-effects")
    assert len(why) == 4
    # exactly one payment rests on a human override, signed by the Head of Purchasing
    assert sum(r[4] == "Head-of-Purchasing" for r in why) == 1
    assert all(r[2].endswith("#Acme") for r in why), "effects are never acts of the agent"
    assert any(r[1] == "N2" and r[0].endswith("#Deny") for r in _rows(s, "stopped-by-norm"))
    assert len(_rows(s, "human-approvals")) == 2
    assert len(_rows(s, "denied-attempts")) == 5
    assert len(_rows(s, "governance-alerts")) == 1


def test_sparql_is_read_only_and_local():
    s = Session(load_scenario("worked-example"))
    with pytest.raises(ValueError):
        s.sparql("SELECT * WHERE { SERVICE <http://example.org/sparql> { ?s ?p ?o } }")
    with pytest.raises(ValueError):
        s.sparql("CLEAR ALL")
    with pytest.raises(Exception):
        s.sparql("DELETE WHERE { ?s ?p ?o } # SELECT")
    app = App("worked-example")
    app.handle("POST", "/api/step", {})
    assert app.handle("GET", "/api/crm", {})["triples"] > 0
    assert len(app.handle("GET", "/api/queries", {})["queries"]) == 5


# ---------------------------------------------------------------- Greek GUI (web/el.json, display only)
EL = json.loads((WEB_DIR / "el.json").read_text(encoding="utf-8"))


def _greek(text: str) -> bool:
    return text in EL["exact"] or any(re.search(p, text) for p, _ in EL["patterns"])


def test_greek_covers_the_scenarios_and_what_the_engine_says():
    missing = set()
    def need(*texts):
        missing.update(x for x in texts if x and not _greek(x))
    for sc in SCENARIOS + [None]:
        s = Session(sc)
        s.run_all()
        if sc is None:
            s.free("propose", {"raw": '{"tool":"bank.transfer","args":{"amount":9000,"iban":"DE89SOUTH001"}}'})
            s.free("approve", {"request": s.last_request, "approver": "Head-of-Purchasing"})
            s.free("tick", {"minutes": 60})
            s.free("suspend", {"operator": "Operator-Anna"})
        snap = s.snapshot()
        need(snap["scenario"]["title"], snap["scenario"]["description"],
             *(st["title"] for st in snap["scenario"]["steps"]))
        for h in s.history:
            need(h["title"], h["explain"], h["note"], (h["decision"] or {}).get("reason"),
                 *(r["outcome"] for r in h["trace"]))
        need(*(r["reason"] for r in snap["rejected"]),
             *(e["data"]["note"] for e in snap["log"]["entries"] if e["kind"] == "alert"),
             *(x for c in snap["checks"] for x in (c["severity"], c["check"], c["message"])))
    need(*(q["title"] for q in query_index()))
    assert not missing, f"no Greek translation in web/el.json: {sorted(missing)}"


def test_greek_covers_the_gui():
    js = (WEB_DIR / "app.js").read_text(encoding="utf-8")
    html = (WEB_DIR / "index.html").read_text(encoding="utf-8")
    used = {json.loads(m) for m in re.findall(r'\bth?\(("(?:[^"\\]|\\.)*")', js)}
    used |= {json.loads(m) for m in re.findall(r'^  \[("[^"]*"), \{ tool:', js, re.M)}     # example proposals
    used |= set(re.findall(r'data-t(?: class="\w+")? title="([^"]*)"', html))           # tooltips
    for tag, text in re.findall(r"<(\w+)[^>]*\bdata-t\b[^>]*>(.*?)</\1>", html + js, re.S):
        used.add(re.sub(r"\s+", " ", unescape(text)).strip())
    assert len(used) > 100
    assert not (used - EL["exact"].keys()), sorted(used - EL["exact"].keys())
    for en, el in EL["exact"].items():                  # same arguments on both sides
        assert set(re.findall(r"\{\d\}", en)) == set(re.findall(r"\{\d\}", el)), en

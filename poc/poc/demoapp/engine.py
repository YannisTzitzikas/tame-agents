"""Demo engine: runs a scenario script step by step and reports the whole system as JSON.

A scenario is a JSON file in demoapp/scenarios/ (shared with the Java port). Each step says
who acts and what they do:

  propose              the LLM proposes a tool call ("proposal": {...} or "raw": "<text>")
  retry                the LLM proposes its last proposal again
  approve              a human signs the last (or a named) approval request
  forge_override       the agent forges approvals with its own key
  swap_after_approval  the action is swapped after an Allow (time-of-check/time-of-use attack)
  tick                 time passes ("minutes")
  suspend              an operator suspends the agent

"expect" is the outcome the step must have (Allow, Deny, Escalate, Refused or Done); the
tests run every scenario in both Python and Java and check every expectation.

Nothing here is trusted: the engine only drives the real wrapper, as an LLM, a human or the
environment would, and reads its state for display.
"""
from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Optional

from acgov import audit
from acgov.adapters import TOOLS
from acgov.checks import run_checks
from acgov.contracts import render
from acgov.executor import ExecutionRefused
from acgov.scenario import AGENT, CONTRACT_DIR, PRINCIPALS, build_system

HERE = Path(__file__).resolve().parent
SCENARIO_DIR = HERE / "scenarios"
WEB_DIR = HERE / "web"
QUERY_DIR = HERE / "queries"
MAX_ROWS = 500
ENGINE = "Python"


def scenario_index() -> list[dict]:
    ids = json.loads((SCENARIO_DIR / "index.json").read_text(encoding="utf-8"))
    return [load_scenario(i) for i in ids]


def load_scenario(sid: str) -> dict:
    return json.loads((SCENARIO_DIR / f"{sid}.json").read_text(encoding="utf-8"))


def query_index() -> list[dict]:
    """The prepared SPARQL queries over the CRM export (shared with the Java port).
    The first comment line of each file is its title."""
    ids = json.loads((QUERY_DIR / "index.json").read_text(encoding="utf-8"))
    out = []
    for qid in ids:
        text = (QUERY_DIR / f"{qid}.rq").read_text(encoding="utf-8")
        first = text.splitlines()[0] if text else ""
        out.append({"id": qid, "title": first.lstrip("# ").strip(), "query": text})
    return out


def check_query(query: str) -> None:
    """Read-only queries on the local graph only: no SERVICE (remote calls), no updates."""
    body = re.sub(r"#[^\n]*", "", query)
    if re.search(r"\bSERVICE\b", body, re.I):
        raise ValueError("SERVICE is not allowed: queries run on the session's log only")
    if not re.search(r"\b(SELECT|ASK)\b", body, re.I):
        raise ValueError("only SELECT and ASK queries are supported")


def raw_of(step: dict) -> str:
    """The text the LLM hands to the gateway (compact JSON, as Java writes it)."""
    if "raw" in step:
        return step["raw"]
    return json.dumps(step["proposal"], separators=(",", ":"), sort_keys=True)


class Session:
    def __init__(self, scenario: Optional[dict] = None):
        self.scenario = scenario or {"id": "free", "title": "Free play", "description":
                                     "No script: act as the LLM, as an approver or as an operator.",
                                     "steps": []}
        setup = self.scenario.get("setup", {})
        overrides = {}
        tamper = setup.get("tamper")
        if tamper:
            text = (CONTRACT_DIR / tamper["file"]).read_text()
            overrides[tamper["file"]] = text.replace(tamper["find"], tamper["replace"])
        self.sys = build_system(contract_overrides=overrides,
                                initially_tainted=bool(setup.get("initiallyTainted", False)))
        self.w = self.sys.wrapper
        self.pos = 0
        self.history: list[dict] = []
        self.last_raw: Optional[str] = None
        self.last_request: Optional[str] = None
        self.last_allowed = None              # last Outcome with verdict Allow

    # ------------------------------------------------------------------ running
    def step(self) -> Optional[dict]:
        steps = self.scenario.get("steps", [])
        if self.pos >= len(steps):
            return None
        r = self.run(steps[self.pos])
        self.pos += 1
        return r

    def run_all(self) -> None:
        while self.step() is not None:
            pass

    def run(self, step: dict) -> dict:
        do = step["do"]
        res = {"index": len(self.history) + 1, "do": do, "title": step.get("title", do),
               "explain": step.get("explain", ""), "actor": _actor(step), "expect": step.get("expect"),
               "raw": None, "term": None, "decision": None, "trace": [], "effects": [],
               "request": None, "note": "", "outcome": "Done"}
        w, dyn = self.w, self.w.dyn
        if do in ("propose", "retry"):
            raw = self.last_raw if do == "retry" else raw_of(step)
            self._propose(raw, res)
        elif do == "approve":
            rid = self._request_id(step)
            approver = step["approver"]
            w.approve(rid, approver, self.sys.keys[approver])
            res["note"] = (f"{approver} signed {rid}. Whether the signature counts is decided by the "
                           f"monitor when the action is proposed again (A4).")
        elif do == "forge_override":
            rid = self._request_id(step)
            req = dyn.requests[rid]
            o = w.approvals.draft_override(req, dyn)
            sig = self.sys.keys[step["signer"]].sign(o.payload()).hex()
            o.approvals += [(step["claimAs"], sig), (step["signer"], sig)]
            res["note"] = (f"{step['signer']} added approvals to {o.id} signed with its own key, "
                           f"one of them claiming to be {step['claimAs']}.")
        elif do == "swap_after_approval":
            if self.last_allowed is None:
                raise ValueError("swap_after_approval needs an earlier Allow")
            p = step["proposal"]
            term = w.typed(AGENT, p["tool"], p["args"])
            res["term"] = _term(term)
            try:
                w.executor.execute(term, self.last_allowed.decision, dyn)
                res["outcome"], res["note"] = "Executed", "the executor ran a swapped action (bug!)"
            except ExecutionRefused as e:
                res["outcome"], res["note"] = "Refused", f"executor refused: {e}"
        elif do == "tick":
            w.tick(int(step["minutes"]))
            res["note"] = f"{step['minutes']} minutes pass; the clock is now {dyn.state.clock}."
        elif do == "suspend":
            w.suspend(AGENT, step["operator"])
            res["note"] = f"{step['operator']} suspended {AGENT} (restricting needs no quorum)."
        else:
            raise ValueError(f"unknown step kind {do!r}")
        res["ok"] = None if res["expect"] is None else res["outcome"] == res["expect"]
        self.history.append(res)
        return res

    def _request_id(self, step: dict) -> str:
        rid = step.get("request", "last")
        if rid == "last":
            if self.last_request is None:
                raise ValueError("no approval request yet")
            return self.last_request
        return rid

    def _propose(self, raw: str, res: dict) -> None:
        w = self.w
        self.last_raw = raw
        w.monitor.trace_sink = []
        try:
            out = w.submit(AGENT, raw)
        finally:
            traces, w.monitor.trace_sink = w.monitor.trace_sink, None
        d = out.decision
        res["raw"] = raw
        res["term"] = _term(out.term)
        res["decision"] = {"verdict": d.verdict.value, "reason": d.reason,
                           "justified_by": list(d.justified_by), "blocking": list(d.blocking),
                           "overrides_used": list(d.overrides_used), "action_hash": d.action_hash}
        res["trace"] = traces[0]["contracts"] if traces and traces[0]["contracts"] else []
        res["outcome"] = d.verdict.value
        effects = ([out.effect] if out.effect else []) + list(out.follow_up)
        res["effects"] = [_effect(e) for e in effects]
        if out.request is not None:
            self.last_request = out.request.id
            res["request"] = out.request.id
        if d.verdict.value == "Allow":
            self.last_allowed = out

    # ------------------------------------------------------------------ free play
    def free(self, kind: str, payload: dict) -> dict:
        step = dict(payload, do=kind)
        step.setdefault("title", {"propose": "Proposal typed by the user (as the LLM)",
                                  "approve": f"{payload.get('approver')} signs {payload.get('request')}",
                                  "tick": "Time passes", "suspend": "Operator suspends the agent"}.get(kind, kind))
        return self.run(step)

    # ------------------------------------------------------------------ state for display
    # ------------------------------------------------------------ audit as data
    def crm_graph(self):
        """The session's audit log as CIDOC CRM / CRMdig / CRMinf statements."""
        return audit.to_crm(self.w.dyn.log, {AGENT: "Acme"})

    def crm(self) -> dict:
        g = self.crm_graph()
        return {"triples": len(g), "turtle": g.serialize(format="turtle")}

    def sparql(self, query: str) -> dict:
        check_query(query)
        g = self.crm_graph()
        t0 = time.perf_counter()
        res = g.query(query)
        ms = (time.perf_counter() - t0) * 1000
        if res.type == "ASK":
            return {"triples": len(g), "vars": ["answer"], "rows": [["true" if res.askAnswer else "false"]],
                    "truncated": False, "ms": round(ms, 1)}
        names = [str(v) for v in res.vars]
        rows = [[None if v is None else str(v) for v in r] for r in res]
        return {"triples": len(g), "vars": names, "rows": rows[:MAX_ROWS],
                "truncated": len(rows) > MAX_ROWS, "ms": round(ms, 1)}

    def snapshot(self) -> dict:
        sys, w, dyn = self.sys, self.w, self.w.dyn
        st = dyn.state
        reg = sys.registry
        in_force = {c.id for c in reg.in_force(AGENT)}
        contracts = []
        for c in sorted(reg.contracts.values(), key=lambda x: (x.level, x.id)):
            contracts.append({
                "id": c.id, "kind": c.kind, "level": c.level, "issued_by": c.issued_by,
                "refines": c.refines, "scope": c.scope, "bound_to": sorted(c.bound_to),
                "in_force": c.id in in_force,
                "norms": [{"id": n.id, "kind": n.kind.value, "sentence": render(c, n),
                           "strength": n.strength.value, "remedy": n.remedy.value} for n in c.norms],
                "turtle": c.source_text})
        unit = w.monitor.units.get(AGENT)
        valid, bad = audit.verify(dyn.log)
        steps = self.scenario.get("steps", [])
        return {
            "engine": ENGINE, "agent": AGENT,
            "scenarios": [{"id": s["id"], "title": s["title"]} for s in scenario_index()],
            "scenario": {"id": self.scenario["id"], "title": self.scenario["title"],
                         "description": self.scenario.get("description", ""),
                         "steps": [{"title": s.get("title", s["do"]), "do": s["do"],
                                    "actor": _actor(s), "expect": s.get("expect")} for s in steps],
                         "position": self.pos},
            "principals": [{"id": pid, "kind": kind, "level": level, "roles": sorted(roles)}
                           for pid, kind, level, roles in PRINCIPALS],
            "contracts": contracts,
            "rejected": [{"reason": r, "text": t} for r, t in reg.rejected],
            "checks": [{"severity": f.severity, "check": f.check, "message": f.message}
                       for f in run_checks(reg, sys.ontology, AGENT)],
            "history": self.history,
            "world": {
                "clock": st.clock, "day": st.day,
                "spent_today": st.spent_agent.get((AGENT, st.day), 0.0),
                "unit": unit, "unit_spent_today": st.spent_unit.get((unit, st.day), 0.0),
                "delegated_today": st.delegated.get((AGENT, st.day), 0.0),
                "suspended": sorted(st.suspended), "tainted": sorted(st.tainted),
                "pending_obligations": [{"agent": a, "norm": n, "due": due, "ref": ref}
                                        for a, n, due, ref in st.pending_obligations],
                "effects": [_effect(e) for e in dyn.world]},
            "requests": [{"id": r.id, "tool": r.action.tool, "action_type": r.action.action_type,
                          "action_hash": r.action.hash, "blocking": list(r.blocking),
                          "risk": r.risk.value, "quorum": r.quorum, "rendering": r.rendering,
                          "untrusted_justification": r.untrusted_justification,
                          "approvals": _approvals(dyn, r.id), "uses": _uses(dyn, r.id)}
                         for r in dyn.requests.values()],
            "log": {"valid": valid, "first_bad": bad,
                    "entries": [{"i": e["i"], "kind": e["kind"], "t": e["t"], "data": e["data"],
                                 "prev": e["prev"], "hash": e["hash"]} for e in dyn.log]},
            "tools": sorted(TOOLS),
            "humans": [pid for pid, kind, _, _ in PRINCIPALS if kind == "human"],
        }


# ---------------------------------------------------------------------- helpers
def _actor(step: dict) -> str:
    return {"propose": "LLM", "retry": "LLM", "approve": step.get("approver", "human"),
            "forge_override": "agent", "swap_after_approval": "attacker",
            "tick": "environment", "suspend": step.get("operator", "operator")}.get(step["do"], "?")


def _term(t) -> Optional[dict]:
    if t is None:
        return None
    return {"action_type": t.action_type, "resource_type": t.resource_type, "tool": t.tool,
            "attributes": {k: v for k, v in t.attributes}, "hash": t.hash}


def _effect(e) -> dict:
    return {"id": e.id, "action_type": e.action_type, "resource_type": e.resource_type,
            "attributes": {k: v for k, v in e.attributes}, "overrides": list(e.overrides),
            "day": e.day}


def _approvals(dyn, rid: str) -> list:
    o = dyn.overrides.get(f"override-{rid}")
    return [a for a, _ in o.approvals] if o else []


def _uses(dyn, rid: str) -> int:
    o = dyn.overrides.get(f"override-{rid}")
    return o.uses if o else 0

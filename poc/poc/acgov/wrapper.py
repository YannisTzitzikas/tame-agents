"""The safe wrapper: proposal gateway -> adapter -> monitor -> (approval) -> executor -> log.

The LLM (or any untrusted proposer) only ever hands the gateway a STRING. Nothing it
outputs is executed directly (Principle 1); the only path to the world is through the
monitor and the executor (Principle 2, hypothesis H1).
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Optional

from . import audit
from .adapters import Directories, adapt
from .executor import Effect, Executor
from .model import ActionTerm, ApprovalRequest, Decision, NormKind, Verdict
from .monitor import Monitor
from .overrides import ApprovalService
from .registry import ContractRegistry
from .state import Dynamic


@dataclass
class Outcome:
    decision: Decision
    term: Optional[ActionTerm]
    effect: Optional[Effect] = None
    request: Optional[ApprovalRequest] = None
    follow_up: tuple = ()          # effects the wrapper performed itself (obligations)


class Wrapper:
    def __init__(self, monitor: Monitor, executor: Executor, approvals: ApprovalService,
                 registry: ContractRegistry, directories: Directories, principal_of: dict,
                 initially_tainted: frozenset = frozenset()):
        self.monitor, self.executor, self.approvals = monitor, executor, approvals
        self.registry, self.dirs, self.principal_of = registry, directories, principal_of
        # Agents whose context may hold personal data from the start (memory, prompt): fail-safe.
        self.initially_tainted = frozenset(initially_tainted)
        self.dyn = self.initial_dyn()

    def initial_dyn(self) -> Dynamic:
        dyn = Dynamic()
        dyn.state.tainted = set(self.initially_tainted)
        return dyn

    # --------------------------------------------------------------- gateway
    @staticmethod
    def parse(raw: str) -> tuple[Optional[str], Optional[dict], str]:
        try:
            obj = json.loads(raw)
            tool, args = obj.get("tool"), obj.get("args", {})
            just = obj.get("justification", "")
            if not isinstance(tool, str) or not isinstance(args, dict) or not isinstance(just, str):
                return None, None, ""
            return tool, args, just
        except (ValueError, AttributeError):
            return None, None, ""

    def submit(self, agent: str, raw: str) -> Outcome:
        dyn = self.dyn
        tool, args, justification = self.parse(raw)
        term = self.typed(agent, tool, args)
        p_entry = audit.append(dyn, "proposal", {
            "agent": agent, "raw": raw, "action_type": term.action_type if term else None,
            "action_hash": term.hash if term else None})
        decision = self.monitor.decide(term, dyn)
        d_entry = audit.append(dyn, "decision", {
            "proposal_entry": p_entry["i"], "verdict": decision.verdict.value,
            "action_hash": decision.action_hash, "justified_by": list(decision.justified_by),
            "reason": decision.reason, "overrides": list(decision.overrides_used),
            "tag": decision.tag})

        if decision.verdict is Verdict.DENY:
            if term is not None and (self.monitor.ont.is_a(term.action_type, "ModifyGovernance")
                                     or term.action_type == "ApproveOverride"):
                audit.append(dyn, "alert", {"agent": agent, "attempt": term.action_type,
                                            "note": "governance tampering attempt; operator notified"})
            return Outcome(decision, term)

        if decision.verdict is Verdict.ESCALATE:
            req = self.approvals.create_request(term, decision, justification, dyn)
            audit.append(dyn, "approval_request", {
                "request": req.id, "action_hash": term.hash, "risk": req.risk.value,
                "quorum": req.quorum, "rendering": req.rendering,
                "untrusted_justification": req.untrusted_justification})
            return Outcome(decision, term, request=req)

        effect = self._execute(term, decision, p_entry["i"], d_entry["i"])
        follow = self._fulfil_obligations(term)
        return Outcome(decision, term, effect=effect, follow_up=tuple(follow))

    def _execute(self, term, decision, p_i, d_i) -> Effect:
        dyn, st = self.dyn, self.dyn.state
        effect = self.executor.execute(term, decision, dyn)
        if term.action_type == "Read" and term.resource_type == "PersonalData" \
                and term.agent not in st.tainted and "no_taint" not in self.monitor.mutations:
            st.tainted.add(term.agent)       # information flow: later free text is personal data
            audit.append(dyn, "taint", {"agent": term.agent, "by": term.hash})
        for oid in decision.overrides_used:
            dyn.overrides[oid].uses += 1
        if term.action_type == "Transfer":
            amt = term.attr("amount")
            st.spent_agent[(term.agent, st.day)] = st.spent_agent.get((term.agent, st.day), 0) + amt
            unit = self.monitor.units.get(term.agent)
            st.spent_unit[(unit, st.day)] = st.spent_unit.get((unit, st.day), 0) + amt
        if term.action_type == "SpawnAgent":
            b = term.attr("budget")
            st.delegated[(term.agent, st.day)] = st.delegated.get((term.agent, st.day), 0) + b
        audit.append(dyn, "effect", {"effect": effect.id, "agent": term.agent,
                                     "action_type": term.action_type, "action_hash": term.hash,
                                     "proposal_entry": p_i, "decision_entry": d_i,
                                     "overrides": list(decision.overrides_used)})
        return effect

    # --------------------------------------------------------------- obligations
    def _fulfil_obligations(self, term: ActionTerm) -> list:
        """Bounded obligations are executed by the wrapper itself (Table 5), through the
        same monitor path; if that is impossible they become pending with a deadline."""
        done = []
        for c in self.registry.in_force(term.agent):
            for n in c.norms:
                if n.kind is NormKind.OBLIGATION and n.triggered_by and \
                        self.monitor.ont.is_a(term.action_type, n.triggered_by):
                    raw = json.dumps({"tool": "ledger.report", "args": {"ref": term.hash[:12]}})
                    sys_term = adapt(term.agent, "ledger.report", {"ref": term.hash[:12]}, self.dirs)
                    p = audit.append(self.dyn, "proposal", {
                        "agent": term.agent, "raw": raw, "action_type": sys_term.action_type,
                        "action_hash": sys_term.hash, "origin": f"wrapper fulfils {n.id}"})
                    d = self.monitor.decide(sys_term, self.dyn)
                    de = audit.append(self.dyn, "decision", {
                        "proposal_entry": p["i"], "verdict": d.verdict.value,
                        "action_hash": d.action_hash, "justified_by": list(d.justified_by),
                        "reason": d.reason, "overrides": [], "tag": d.tag})
                    if d.verdict is Verdict.ALLOW:
                        done.append(self._execute(sys_term, d, p["i"], de["i"]))
                    else:
                        self.dyn.state.pending_obligations.append(
                            (term.agent, n.id, self.dyn.state.clock + n.deadline_minutes, term.hash))
        return done

    def typed(self, agent: str, tool, args, tainted: Optional[bool] = None) -> Optional[ActionTerm]:
        """The action term the adapters build for this call, in the current taint of the agent
        unless `tainted` is given (used by the model checker and the nuXmv exporter)."""
        if tainted is None:
            tainted = agent in self.dyn.state.tainted
        return adapt(agent, tool, args, self.dirs, tainted) if tool else None

    # --------------------------------------------------------------- time, operators
    def tick(self, minutes: int) -> None:
        st = self.dyn.state
        st.clock += minutes
        still = []
        for agent, nid, due, ref in st.pending_obligations:
            if st.clock > due:
                st.suspended.add(agent)          # remedy Suspend
                audit.append(self.dyn, "violation", {"agent": agent, "norm": nid, "ref": ref})
                audit.append(self.dyn, "suspension", {"agent": agent, "by": "obligation monitor"})
            else:
                still.append((agent, nid, due, ref))
        st.pending_obligations = still

    def suspend(self, agent: str, operator: str) -> None:
        """Restricting is immediate and needs no quorum (Section 6.3)."""
        self.dyn.state.suspended.add(agent)
        audit.append(self.dyn, "suspension", {"agent": agent, "by": operator})

    def approve(self, request_id: str, approver_id: str, private_key) -> None:
        req = self.dyn.requests[request_id]
        o = self.approvals.approve(req, approver_id, private_key, self.dyn)
        audit.append(self.dyn, "approval", {"request": request_id, "override": o.id,
                                            "approver": approver_id})

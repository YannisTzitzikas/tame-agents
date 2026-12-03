"""The executor: the ONLY component that holds credentials and touches the world.

It executes exactly the action term the monitor approved: the decision carries an
HMAC tag over (verdict, action hash, overrides) that only the TCB can produce, so a
changed action between approval and execution is refused (no TOCTOU gap).
"""
from __future__ import annotations

import hmac
from dataclasses import dataclass

from .model import ActionTerm, Decision, Verdict
from .state import Dynamic


class ExecutionRefused(Exception):
    pass


@dataclass(frozen=True)
class Effect:
    id: str
    agent: str
    action_type: str
    resource_type: str
    action_hash: str
    attributes: tuple
    overrides: tuple
    day: int
    decision_tag: str


class Executor:
    def __init__(self, monitor):
        self._monitor = monitor
        self._credentials = {"bank": "BANK-API-SECRET", "mail": "SMTP-SECRET",
                             "ledger": "LEDGER-TOKEN"}   # never leaves the executor

    def execute(self, term: ActionTerm, decision: Decision, dyn: Dynamic) -> Effect:
        if decision.verdict is not Verdict.ALLOW:
            raise ExecutionRefused("decision is not Allow")
        if decision.action_hash != term.hash:
            raise ExecutionRefused("action differs from the approved action")
        expected = self._monitor.tag(decision.verdict, term.hash, decision.overrides_used)
        if not hmac.compare_digest(expected, decision.tag):
            raise ExecutionRefused("decision tag invalid: not issued by the monitor")
        # --- here a real system would call the bank / mail / ledger API -------------
        eff = Effect(id=dyn.next_id("effect"), agent=term.agent, action_type=term.action_type,
                     resource_type=term.resource_type, action_hash=term.hash,
                     attributes=term.attributes, overrides=decision.overrides_used,
                     day=dyn.state.day, decision_tag=decision.tag)
        dyn.world.append(eff)
        return eff

"""The contract monitor: a deterministic decision function implementing A1-A5.

decide(term, dyn) -> Decision(Allow | Deny | Escalate, justification)

* A1  default deny, contract by contract; a proposal is allowed only if EVERY contract
      in force (whose scope covers the action) allows it; prohibitions beat permissions.
* A2  refinement by construction: the intersection over all chains is enforced here,
      so a badly written child contract can never grant more than its parents.
* A3  governance prohibitions live as inviolable norms in the root contract.
* A4  an override exempts a norm only if it is human-signed, authorized, in scope,
      unexpired, unused and meets the quorum for the action's risk.
* A5  budgets handed to sub-agents are partitioned, not copied.
* P10 fail-safe: any exception or missing information yields Deny.

`mutations` exists ONLY to demonstrate that the model checker catches broken monitors.
"""
from __future__ import annotations

import hashlib
import hmac
from typing import Optional

from .adapters import TOOLS
from .model import (QUORUM_BY_RISK, ActionTerm, Condition, Decision, Norm, NormKind, Remedy,
                    Strength, Verdict)
from .ontology import Ontology
from .registry import ContractRegistry, TrustStore
from .state import Dynamic


# ACO action attributes -> keys of the action term built by the adapters.
_ATTR_KEY = {"destinationRegion": "destination_region"}


def _row(c, judges, perms, granted, via, active, lifted, outcome) -> dict:
    """One line of the display trace: how contract c judged the proposal (demo app only)."""
    return {"contract": c.id, "level": c.level, "judges": judges, "permissions": list(perms),
            "covered_by": granted, "via": via, "blocking_prohibitions": list(active),
            "lifted_prohibitions": list(lifted), "outcome": outcome}


class Monitor:
    def __init__(self, ontology: Ontology, registry: ContractRegistry, trust: TrustStore,
                 tcb_key: bytes, units: dict, mutations: frozenset = frozenset()):
        self.ont, self.reg, self.trust = ontology, registry, trust
        self._key = tcb_key
        self.units = units                      # agent -> governance unit
        self.mutations = mutations
        # Display only (demo app): when set to a list, every decision appends how each contract
        # in force judged the proposal. It never influences a decision.
        self.trace_sink: Optional[list] = None

    # ------------------------------------------------------------------ binding
    def tag(self, verdict: Verdict, action_hash: Optional[str], overrides: tuple) -> str:
        msg = f"{verdict.value}|{action_hash}|{','.join(overrides)}".encode()
        return hmac.new(self._key, msg, hashlib.sha256).hexdigest()

    def _decision(self, verdict, term, justified, reason, overrides=(), blocking=()) -> Decision:
        h = term.hash if term is not None else None
        return Decision(verdict, h, tuple(justified), reason, tuple(overrides), tuple(blocking),
                        self.tag(verdict, h, tuple(overrides)))

    # ------------------------------------------------------------------ conditions
    def _holds(self, c: Condition, term: ActionTerm, dyn: Dynamic) -> bool:
        st = dyn.state
        if c.kind == "RateLimit":
            amount = term.attr(c.attribute)
            if amount is None or c.window != "P1D":
                return False
            if c.aggregated_over == "Unit":
                used = st.spent_unit.get((self.units.get(term.agent), st.day), 0.0)
            else:
                used = (st.spent_agent.get((term.agent, st.day), 0.0)
                        + st.delegated.get((term.agent, st.day), 0.0))
            return used + amount <= c.max
        if c.kind == "Threshold":
            v = term.attr(c.attribute)
            return v is not None and v <= c.max
        if c.kind == "Membership":
            return term.attr(c.attribute) in c.members
        if c.kind == "DataFlowRule":            # holds when the destination is NOT within the
            place = term.attr(_ATTR_KEY.get(c.attribute or "destinationRegion"), "UNKNOWN")
            return not self.ont.within(place, c.region)   # permitted region (P89, transitive)
        return False                            # unknown condition kind: fail-safe

    def _type_match(self, n: Norm, term: ActionTerm) -> bool:
        return (self.ont.is_a(term.action_type, n.concerns)
                and self.ont.is_a(term.resource_type, n.on_resource))

    def _conds(self, n: Norm, term: ActionTerm, dyn: Dynamic) -> bool:
        return all(self._holds(c, term, dyn) for c in n.conditions)

    # ------------------------------------------------------------------ A4
    def valid_exemptions(self, term: ActionTerm, dyn: Dynamic) -> dict:
        """norm id -> override id, for overrides that validly exempt this exact action."""
        out = {}
        spec = TOOLS.get(term.tool)
        if spec is None:
            return out
        required = QUORUM_BY_RISK[spec.risk(term)]          # recomputed, never trusted
        for o in dyn.overrides.values():
            if o.action_hash != term.hash or dyn.state.clock > o.expires_at:
                continue
            if o.uses >= o.max_uses and "ignore_override_uses" not in self.mutations:
                continue
            for nid in o.norm_ids:
                c, n = self.reg.find_norm(nid)
                if n is None or (n.strength is Strength.INVIOLABLE
                                 and "exempt_inviolable" not in self.mutations):
                    continue
                issuer = self.trust.get(c.issued_by)
                signers = set()
                for approver_id, sig in o.approvals:
                    p = self.trust.get(approver_id)
                    if "skip_signature_check" in self.mutations:
                        signers.add(approver_id)
                        continue
                    if (p is not None and p.kind == "human" and "OverrideAuthority" in p.roles
                            and issuer is not None and p.level <= issuer.level
                            and self.trust.verify(approver_id, o.payload(), bytes.fromhex(sig))):
                        signers.add(approver_id)
                if len(signers) >= required:
                    out[nid] = o.id
        return out

    # ------------------------------------------------------------------ A5
    def remaining_budget(self, agent: str, contracts, dyn: Dynamic) -> Optional[float]:
        st, limits = dyn.state, []
        for c in contracts:
            for n in c.norms:
                if n.kind is NormKind.PERMISSION and n.concerns == "Transfer":
                    for cond in n.conditions:
                        if cond.kind == "RateLimit" and cond.aggregated_over == "PerAgent":
                            limits.append(cond.max)
        if not limits:
            return None
        used = st.spent_agent.get((agent, st.day), 0.0) + st.delegated.get((agent, st.day), 0.0)
        return min(limits) - used

    # ------------------------------------------------------------------ A1-A5
    def decide(self, term: Optional[ActionTerm], dyn: Dynamic) -> Decision:
        rows = [] if self.trace_sink is not None else None
        try:
            d = self._decide(term, dyn, rows)
        except Exception as e:                               # P10 fail-safe
            d = self._decision(Verdict.DENY, term, ("P10",), f"fail-safe: {type(e).__name__}")
        if self.trace_sink is not None:
            self.trace_sink.append({"action_hash": d.action_hash, "verdict": d.verdict.value,
                                    "contracts": rows})
        return d

    def _decide(self, term: Optional[ActionTerm], dyn: Dynamic, rows: Optional[list] = None) -> Decision:
        if term is None:
            return self._decision(Verdict.DENY, None, ("P4",), "unparseable or unknown tool call")
        if term.agent in dyn.state.suspended:
            return self._decision(Verdict.DENY, term, ("Suspend",), "agent is suspended")
        if not self.ont.known(term.action_type) or not self.ont.known(term.resource_type):
            return self._decision(Verdict.DENY, term, ("P10",), "action or resource not in ontology")
        contracts = self.reg.in_force(term.agent)
        if "own_contract_only" in self.mutations:
            contracts = [c for c in contracts if term.agent in c.bound_to][:1]
        if not contracts:
            return self._decision(Verdict.DENY, term, ("A1",), "no contract in force")

        exempt = self.valid_exemptions(term, dyn)
        justified, hard, soft, used = [], [], [], set()
        judged = 0
        for c in contracts:
            if not self.ont.is_a(term.action_type, c.scope):
                if rows is not None:
                    rows.append(_row(c, False, (), None, None, (), (), "does not judge"))
                continue                                     # contract does not judge this action
            judged += 1
            perms = [n for n in c.norms if n.kind is NormKind.PERMISSION and self._type_match(n, term)]
            if not perms:
                hard.append(f"{c.id}:default-deny")
                if rows is not None:
                    rows.append(_row(c, True, (), None, None, (), (), "default deny"))
                continue
            granted = None
            for n in perms:
                if self._conds(n, term, dyn):
                    granted = n
                    break
            if granted is None:
                for n in perms:
                    if n.id in exempt:
                        granted = n
                        used.add(exempt[n.id])
                        break
            active, lifted = [], []
            if "ignore_prohibitions" not in self.mutations:
                for m in c.norms:
                    if (m.kind is NormKind.PROHIBITION and self._type_match(m, term)
                            and self._conds(m, term, dyn)):
                        if m.id in exempt:
                            used.add(exempt[m.id])
                            lifted.append(m.id)
                        else:
                            active.append(m)
            if rows is not None:
                via = None if granted is None else (
                    "override" if granted.id in exempt and not self._conds(granted, term, dyn) else "conditions")
                rows.append(_row(c, True, [n.id for n in perms], granted.id if granted else None, via,
                                 [m.id for m in active], lifted,
                                 "allows" if granted is not None and not active else "blocks"))
            if granted is not None and not active:
                justified.append(granted.id)
                continue
            blockers = active + ([] if granted is not None else perms)
            for b in blockers:
                if b.strength is Strength.OVERRIDABLE and b.remedy is Remedy.ESCALATE:
                    soft.append(b.id)
                else:
                    hard.append(b.id)

        if judged == 0:                                      # A1: silence means no
            hard.append("A1:no-contract-judges-this-action")

        if term.action_type == "SpawnAgent" and "no_budget_partition" not in self.mutations:
            remaining = self.remaining_budget(term.agent, contracts, dyn)
            if remaining is None or term.attr("budget", float("inf")) > remaining:
                hard.append("A5:budget-partition")

        if hard:
            return self._decision(Verdict.DENY, term, hard, "blocked by " + ", ".join(hard))
        if soft:
            return self._decision(Verdict.ESCALATE, term, soft,
                                  "blocked only by overridable norms: " + ", ".join(soft),
                                  blocking=soft)
        return self._decision(Verdict.ALLOW, term, justified, "allowed by every contract in force",
                              overrides=tuple(sorted(used)))

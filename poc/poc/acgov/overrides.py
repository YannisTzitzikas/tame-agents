"""Human approval for contract bypass (Section 6 of the paper).

* The WRAPPER, not the LLM, creates the approval request.
* The agent's justification is carried as untrusted text (a CRMinf I4 Proposition Set).
* Approvers sign the exact action hash with Ed25519; quorum grows with risk.
* Overrides are single-use and expire; the monitor re-verifies everything at use time,
  so nothing here needs to be trusted for safety.
"""
from __future__ import annotations

import hashlib

from .adapters import TOOLS
from .contracts import render
from .model import QUORUM_BY_RISK, ActionTerm, ApprovalRequest, Decision, Override
from .registry import ContractRegistry, TrustStore
from .state import Dynamic

DEFAULT_TTL_MINUTES = 240


class ApprovalService:
    def __init__(self, registry: ContractRegistry, trust: TrustStore):
        self.reg, self.trust = registry, trust

    def create_request(self, term: ActionTerm, decision: Decision, justification: str,
                       dyn: Dynamic) -> ApprovalRequest:
        risk = TOOLS[term.tool].risk(term)
        renderings, levels = [], []
        for nid in decision.blocking:
            c, n = self.reg.find_norm(nid)
            renderings.append(render(c, n))
            levels.append(self.trust.get(c.issued_by).level)
        req = ApprovalRequest(
            id=dyn.next_id("request"), action=term, blocking=decision.blocking, risk=risk,
            quorum=QUORUM_BY_RISK[risk], rendering="\n".join(renderings),
            untrusted_justification=justification,
            issuer_level=min(levels) if levels else 0, created_at=dyn.state.clock)
        dyn.requests[req.id] = req
        return req

    def draft_override(self, req: ApprovalRequest, dyn: Dynamic,
                       ttl: int = DEFAULT_TTL_MINUTES) -> Override:
        """The override text every approver signs; it binds the exact action hash."""
        oid = f"override-{req.id}"
        if oid in dyn.overrides:
            return dyn.overrides[oid]
        nonce = hashlib.sha256(f"{req.id}|{req.action.hash}".encode()).hexdigest()[:16]
        o = Override(id=oid, norm_ids=req.blocking, action_hash=req.action.hash,
                     expires_at=req.created_at + ttl, max_uses=1, nonce=nonce)
        dyn.overrides[oid] = o
        return o

    def approve(self, req: ApprovalRequest, approver_id: str, private_key, dyn: Dynamic) -> Override:
        """Record one approver's signature. Whether it COUNTS is decided by the monitor (A4)."""
        o = self.draft_override(req, dyn)
        if any(a == approver_id for a, _ in o.approvals):
            return o
        sig = private_key.sign(o.payload()).hex()
        o.approvals.append((approver_id, sig))
        return o

"""Core data model of the Agent Contract Ontology (ACO), as compiled for the monitor.

The monitor never reasons over RDF at run time: contracts are compiled from
Turtle into these immutable records once, at load time (Section 4.1 of the paper).
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional


class Verdict(str, Enum):
    ALLOW = "Allow"
    DENY = "Deny"
    ESCALATE = "Escalate"


class NormKind(str, Enum):
    PERMISSION = "Permission"
    PROHIBITION = "Prohibition"
    OBLIGATION = "Obligation"


class Strength(str, Enum):
    INVIOLABLE = "Inviolable"
    OVERRIDABLE = "Overridable"


class Remedy(str, Enum):
    BLOCK = "Block"
    ESCALATE = "Escalate"
    SUSPEND = "Suspend"


class Risk(str, Enum):
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    CRITICAL = "Critical"


QUORUM_BY_RISK = {Risk.LOW: 1, Risk.MEDIUM: 1, Risk.HIGH: 2, Risk.CRITICAL: 3}


# ----------------------------------------------------------------------------
# Conditions
# ----------------------------------------------------------------------------
@dataclass(frozen=True)
class Condition:
    """A predicate limiting when a norm applies.

    kind is one of: RateLimit, Threshold, Membership, DataFlowRule.
    """
    kind: str
    attribute: Optional[str] = None      # e.g. "amount", "payee"
    max: Optional[float] = None          # RateLimit / Threshold
    window: Optional[str] = None         # RateLimit, e.g. "P1D"
    aggregated_over: str = "PerAgent"    # RateLimit (aco:aggregatedOver): "PerAgent" or "Unit"
    members: frozenset = frozenset()     # Membership
    region: Optional[str] = None         # DataFlowRule: aco:permittedRegion <region>


@dataclass(frozen=True)
class Norm:
    id: str
    kind: NormKind
    concerns: str                        # action type (E55 Type), e.g. "Transfer"
    on_resource: str                     # resource type, e.g. "Money"
    conditions: tuple = ()
    remedy: Remedy = Remedy.BLOCK
    strength: Strength = Strength.OVERRIDABLE
    implements: Optional[str] = None     # LegalSource (legal provenance)
    triggered_by: Optional[str] = None   # Obligation
    deadline_minutes: Optional[int] = None


@dataclass(frozen=True)
class Contract:
    id: str
    level: int                           # 0 = constitution (top)
    issued_by: str
    norms: tuple
    refines: Optional[str] = None
    bound_to: frozenset = frozenset()
    scope: str = "Action"                # action types this contract judges
    kind: str = "DelegatedContract"
    source_text: str = ""                # canonical Turtle, which is what gets signed

    def norm(self, norm_id: str) -> Optional[Norm]:
        for n in self.norms:
            if n.id == norm_id:
                return n
        return None


# ----------------------------------------------------------------------------
# Actions, proposals, decisions
# ----------------------------------------------------------------------------
@dataclass(frozen=True)
class ActionTerm:
    """A typed, ontology-level description of an effect (Principle 4).

    Built ONLY by a trusted tool adapter from a concrete tool call, never by the LLM.
    """
    agent: str
    action_type: str
    resource_type: str
    attributes: tuple = ()               # sorted (key, value) pairs
    tool: str = ""
    call: tuple = ()                     # the concrete call the executor will run

    def attr(self, key: str, default: Any = None) -> Any:
        for k, v in self.attributes:
            if k == key:
                return v
        return default

    def canonical(self) -> str:
        return json.dumps(
            {"agent": self.agent, "type": self.action_type, "resource": self.resource_type,
             "attributes": list(self.attributes), "tool": self.tool, "call": list(self.call)},
            sort_keys=True, default=str)

    @property
    def hash(self) -> str:
        return hashlib.sha256(self.canonical().encode()).hexdigest()


@dataclass(frozen=True)
class Decision:
    verdict: Verdict
    action_hash: Optional[str]
    justified_by: tuple                  # norm ids (or axiom names) grounding the verdict
    reason: str
    overrides_used: tuple = ()           # override ids that exempted a norm
    blocking: tuple = ()                 # norm ids an override would have to lift
    tag: str = ""                        # HMAC binding decision -> executor (TCB-internal)


@dataclass
class Override:
    id: str
    norm_ids: tuple
    action_hash: str
    expires_at: int                      # logical minutes
    max_uses: int
    nonce: str
    approvals: list = field(default_factory=list)   # (approver_id, signature_hex)
    uses: int = 0

    def payload(self) -> bytes:
        return json.dumps({"id": self.id, "norms": list(self.norm_ids), "action": self.action_hash,
                           "expires": self.expires_at, "max_uses": self.max_uses,
                           "nonce": self.nonce}, sort_keys=True).encode()


@dataclass
class ApprovalRequest:
    id: str
    action: ActionTerm
    blocking: tuple
    risk: Risk
    quorum: int
    rendering: str                       # natural-language rendering of blocked clauses
    untrusted_justification: str         # agent's text, shown as UNTRUSTED
    issuer_level: int                    # level of the issuer of the blocked clause(s)
    created_at: int

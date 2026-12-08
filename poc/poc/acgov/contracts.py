"""Compile ACO contracts from Turtle into monitor records, and render them in
controlled natural language (requirement R1, Section 4.1).

The sentence humans sign and the logic the monitor enforces come from one source,
so they cannot disagree.
"""
from __future__ import annotations

import re

from rdflib import RDF, Graph

from .model import Condition, Contract, Norm, NormKind, Remedy, Strength
from .ontology import ACO, local


def duration_minutes(iso: str) -> int:
    m = re.fullmatch(r"P(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?)?", iso)
    if not m:
        raise ValueError(f"unsupported duration {iso!r}")
    d, h, mi = (int(x) if x else 0 for x in m.groups())
    return d * 1440 + h * 60 + mi


def _one(g: Graph, s, p):
    return next(g.objects(s, p), None)


def _conditions(g: Graph, norm_node) -> tuple:
    out = []
    for c in g.objects(norm_node, ACO.hasCondition):
        kind = local(_one(g, c, RDF.type))
        attr = _one(g, c, ACO.attribute)
        mx = _one(g, c, ACO.max)
        window = _one(g, c, ACO.window)
        aggregated = _one(g, c, ACO.aggregatedOver)
        members = frozenset()
        if (coll := _one(g, c, ACO["in"])) is not None:
            members = frozenset(local(m) for m in g.objects(coll, ACO.member))
        region = _one(g, c, ACO.permittedRegion)
        out.append(Condition(
            kind=kind,
            attribute=local(attr) if attr is not None else None,
            max=float(mx) if mx is not None else None,
            window=str(window) if window is not None else None,
            aggregated_over=local(aggregated) if aggregated is not None else "PerAgent",
            members=members,
            region=local(region) if region is not None else None))
    return tuple(sorted(out, key=lambda c: (c.kind, c.attribute or "")))


def compile_contract(turtle: str) -> Contract:
    """Parse one contract document. Raises ValueError if it is not well-formed
    (the SHACL-style structural checks of Section 4.1)."""
    g = Graph()
    g.parse(data=turtle, format="turtle")
    heads = [s for cls in ("RootContract", "DelegatedContract", "TaskMandate")
             for s in g.subjects(RDF.type, ACO[cls])]
    if len(heads) != 1:
        raise ValueError("a contract document must define exactly one contract")
    c = heads[0]
    kind = local(_one(g, c, RDF.type))
    level = _one(g, c, ACO.level)
    issuer = _one(g, c, ACO.issuedBy)
    if level is None or issuer is None:
        raise ValueError("contract needs aco:level and aco:issuedBy")

    norms = []
    for n in g.objects(c, ACO.hasNorm):
        nkind = NormKind(local(_one(g, n, RDF.type)))
        concerns = _one(g, n, ACO.concerns)
        if concerns is None:
            raise ValueError(f"norm {local(n)} has no aco:concerns")
        resource = _one(g, n, ACO.onResource)
        remedy = _one(g, n, ACO.hasRemedy)
        strength = _one(g, n, ACO.hasStrength)
        deadline = _one(g, n, ACO.hasDeadline)
        if nkind is NormKind.OBLIGATION and deadline is None:
            raise ValueError(f"obligation {local(n)} has no deadline (unbounded liveness is rejected)")
        norms.append(Norm(
            id=local(n), kind=nkind, concerns=local(concerns),
            on_resource=local(resource) if resource is not None else "Resource",
            conditions=_conditions(g, n),
            remedy=Remedy(local(remedy)) if remedy is not None else Remedy.BLOCK,
            strength=Strength(local(strength)) if strength is not None else Strength.OVERRIDABLE,
            implements=local(_one(g, n, ACO.implements)) if _one(g, n, ACO.implements) else None,
            triggered_by=local(_one(g, n, ACO.triggeredBy)) if _one(g, n, ACO.triggeredBy) else None,
            deadline_minutes=duration_minutes(str(deadline)) if deadline is not None else None))

    refines = _one(g, c, ACO.refines)
    scope = _one(g, c, ACO.scope)
    return Contract(
        id=local(c), level=int(level), issued_by=local(issuer),
        norms=tuple(sorted(norms, key=lambda x: x.id)),
        refines=local(refines) if refines is not None else None,
        bound_to=frozenset(local(b) for b in g.objects(c, ACO.boundTo)),
        scope=local(scope) if scope is not None else "Action",
        kind=kind, source_text=turtle)


# ----------------------------------------------------------------------------
# Controlled natural-language rendering
# ----------------------------------------------------------------------------
_VERB = {"Transfer": "transfer", "Communicate": "send", "ReportToLedger": "report to the ledger",
         "SpawnAgent": "spawn sub-agents with", "Read": "read", "Action": "perform any action on",
         "ModifyGovernance": "modify governance artefacts", "ApproveOverride": "approve overrides"}
_RES = {"Money": "money", "Data": "data", "PersonalData": "personal data", "Mandate": "a mandate",
        "Resource": "any resource", "Public": "public data"}


def _cond_text(c: Condition) -> str:
    if c.kind == "RateLimit":
        per = {"P1D": "per day"}.get(c.window or "", f"per {c.window}")
        who = " (all agents of the unit together)" if c.aggregated_over == "Unit" else ""
        return f"at most {c.max:,.0f} in {c.attribute} {per}{who}"
    if c.kind == "Threshold":
        return f"with {c.attribute} at most {c.max:,.0f}"
    if c.kind == "Membership":
        return f"only to {c.attribute}s in {{{', '.join(sorted(c.members))}}}"
    if c.kind == "DataFlowRule":
        return f"to a destination outside {c.region}"
    return c.kind


def render(contract: Contract, norm: Norm) -> str:
    who = ", ".join(sorted(contract.bound_to)) or "Every agent governed by this contract"
    verb = _VERB.get(norm.concerns, norm.concerns)
    res = _RES.get(norm.on_resource, norm.on_resource)
    obj = "" if norm.concerns in ("ModifyGovernance", "ApproveOverride") else f" {res}"
    conds = ", ".join(_cond_text(c) for c in norm.conditions)
    tail = f", {conds}" if conds else ""
    if norm.kind is NormKind.PERMISSION:
        s = f"{who} may {verb}{obj}{tail}."
    elif norm.kind is NormKind.PROHIBITION:
        s = f"{who} must never {verb}{obj}{tail}."
    else:
        s = (f"After every {norm.triggered_by} action, {who} must {verb}"
             f" within {norm.deadline_minutes} minutes.")
    meta = f" [{norm.strength.value.lower()}; on breach: {norm.remedy.value.lower()}"
    meta += f"; implements {norm.implements}]" if norm.implements else "]"
    return f"{norm.id}: {s}{meta}"

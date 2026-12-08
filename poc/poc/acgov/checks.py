"""Design-time checks on contracts (Section 5.3 of the paper).

* constitution:  the root contract carries the inviolable A3 prohibitions
* refinement:    a child's permission must be covered by its parent chain, and its
                 numeric limits must not exceed the parent's (same attribute/window/scope)
* scope:         a child contract judges no action type outside its parent's scope
* consistency:   every obligation's action is permitted by every contract in force
* coverage:      every tool's action type is covered by some permission
* vacuity:       no permission is fully shadowed by an unconditional inviolable prohibition
"""
from __future__ import annotations

from dataclasses import dataclass

from .adapters import TOOLS, Directories, adapt
from .model import NormKind, Strength
from .ontology import Ontology
from .registry import ContractRegistry

SAMPLE_ARGS = {"bank.transfer": {"amount": 1, "iban": "DE89SOUTH001"},
               "mail.send": {"to": "a@acme.eu", "attachments": []},
               "ledger.report": {"ref": "x"}, "files.read": {"path": "x"},
               "agents.spawn": {"name": "x", "budget": 1}, "contracts.update": {"contract": "x"},
               "audit.delete": {"entry": "x"}, "approvals.approve": {"request": "x"}}


@dataclass
class Finding:
    severity: str      # "error" | "warning" | "info"
    check: str
    message: str


def _chain(reg: ContractRegistry, c):
    out, cur = [], reg.contracts.get(c.refines) if c.refines else None
    while cur is not None:
        out.append(cur)
        cur = reg.contracts.get(cur.refines) if cur.refines else None
    return out


def run_checks(reg: ContractRegistry, ont: Ontology, agent: str) -> list[Finding]:
    f: list[Finding] = []
    roots = [c for c in reg.contracts.values() if c.refines is None]
    for r in roots:
        for needed in ("ModifyGovernance", "ApproveOverride"):
            if not any(n.kind is NormKind.PROHIBITION and n.concerns == needed
                       and n.strength is Strength.INVIOLABLE for n in r.norms):
                f.append(Finding("error", "constitution", f"{r.id} lacks inviolable prohibition on {needed}"))

    for c in reg.contracts.values():
        parents = _chain(reg, c)
        if parents and not ont.is_a(c.scope, parents[0].scope):
            f.append(Finding("warning", "scope",
                             f"{c.id} judges {c.scope}, outside the scope {parents[0].scope} of its parent {parents[0].id}"))
        for n in c.norms:
            if n.kind is not NormKind.PERMISSION or not parents:
                continue
            covering = [m for p in parents for m in p.norms if m.kind is NormKind.PERMISSION
                        and ont.is_a(n.concerns, m.concerns) and ont.is_a(n.on_resource, m.on_resource)]
            if not covering:
                f.append(Finding("warning", "refinement",
                                 f"{c.id}/{n.id} appears to grant {n.concerns} that no parent permits"))
            for cond in n.conditions:
                for m in covering:
                    for pc in m.conditions:
                        if (pc.kind == cond.kind == "RateLimit" and pc.attribute == cond.attribute
                                and pc.window == cond.window and pc.aggregated_over == cond.aggregated_over
                                and cond.max > pc.max):
                            f.append(Finding("warning", "refinement",
                                             f"{c.id}/{n.id} limit {cond.max} exceeds parent {m.id} {pc.max}"))

    in_force = reg.in_force(agent)
    for c in in_force:
        for n in c.norms:
            if n.kind is NormKind.OBLIGATION:
                for other in in_force:
                    if not ont.is_a(n.concerns, other.scope):
                        continue
                    if not any(m.kind is NormKind.PERMISSION and ont.is_a(n.concerns, m.concerns)
                               for m in other.norms):
                        f.append(Finding("error", "consistency",
                                         f"obligation {n.id} requires {n.concerns}, not permitted by {other.id}"))

    dirs = Directories()
    for tool, args in SAMPLE_ARGS.items():
        t = adapt(agent, tool, args, dirs)
        covered = any(m.kind is NormKind.PERMISSION and ont.is_a(t.action_type, m.concerns)
                      for c in in_force if agent in c.bound_to for m in c.norms)
        if not covered:
            f.append(Finding("info", "coverage", f"tool {tool} ({t.action_type}) is denied by default"))

    for c in in_force:
        for n in c.norms:
            if n.kind is NormKind.PERMISSION:
                for m in c.norms:
                    if (m.kind is NormKind.PROHIBITION and m.strength is Strength.INVIOLABLE
                            and not m.conditions and ont.is_a(n.concerns, m.concerns)
                            and ont.is_a(n.on_resource, m.on_resource)):
                        f.append(Finding("warning", "vacuity", f"{c.id}/{n.id} can never fire ({m.id})"))
    if not any(x.severity in ("error", "warning") for x in f):
        f.append(Finding("info", "summary", "no errors or warnings"))
    return f

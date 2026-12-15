"""Unbounded verification: export a finite abstraction of the wrapper to nuXmv and prove I1-I6.

`modelcheck.bounded_check` explores the real wrapper up to a depth k. This module removes the
bound. It builds a FINITE abstraction of the same closed system (the wrapper plus the chaotic
environment of `modelcheck`), writes it in SMV, and lets nuXmv decide the invariants over
ALL reachable states, so the result holds for runs of any length and any number of days.

What is extracted from the Python code (by running it, never re-implemented):
  * the action alphabet: `modelcheck.ALPHABET` passed through the real adapters;
  * the monitor's decision table: `Monitor.decide` evaluated on one concrete witness for every
    abstract situation (suspended?, truth of each budget predicate, set of exempted norms);
  * which norms an override validly exempts (`Monitor.valid_exemptions` on real Ed25519
    signatures), and how the environment's approval events change an override's signatures
    (`modelcheck.step` on a concrete request);
  * the independent I5 re-verification (`modelcheck.override_quorum_problems`);
  * obligations and their fulfilment (`Wrapper._fulfil_obligations`);
  * whether a used override still counts (single use);
  * information flow: which proposals the adapters type differently once the agent's context
    may hold personal data (each gets a second, "tainted" action), and which executed
    proposals taint the session (`Wrapper.submit` on a fresh state).
Mutations of the monitor and wrapper therefore flow into the exported model automatically.

The abstraction (sound: every concrete behaviour has an abstract counterpart):
  * money is counted in units of the gcd of all amounts and limits; each daily counter
    saturates one unit above the largest limit it is compared with, which keeps every
    comparison `used + amount <= max` exact;
  * the clock only moves by TICK_DAY (as in `modelcheck`); a tick resets daily counters,
    expires every override (TTLs are shorter than a day) and turns missed obligations into
    suspension. Days are unbounded;
  * overrides lose their identity: older overrides sit in a pool counted per
    (action, norms they validly exempt, independent I5 verdict, used?), saturating at 2.
    Which override a use consumes, and how many leave a saturated pool, is nondeterministic;
  * the last approval request (the only one the environment can still sign) keeps its exact
    signature shape;
  * the audit log is not represented: I4 and I6 become step-wise properties (an effect only
    follows an Allow; no effect deletes or rewrites log entries). The hash chain itself is
    covered by the Python tests.

Run `python -m acgov.smvexport` (needs nuXmv; see `nuxmv_command`).
"""
from __future__ import annotations

import argparse
import itertools
import math
import os
import re
import shlex
import shutil
import subprocess
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from functools import reduce
from pathlib import Path
from typing import Optional

from . import modelcheck as mc
from .adapters import TOOLS
from .model import QUORUM_BY_RISK, Decision, NormKind, Override, Verdict
from .scenario import AGENT, build_system
from .state import Dynamic
from .wrapper import Wrapper

SIG_EVENTS = ("APPROVE", "FORGE_AGENT", "FORGE_JUNIOR")
MODELLED_ENV = {"APPROVE", "RETRY", "FORGE_AGENT", "FORGE_JUNIOR", "INSIDER_OVERRIDE", "TICK_DAY"}
INVARIANTS = ["I1", "I2", "I3", "I4", "I5", "I6", "WF"]
MUTANTS = ["ignore_prohibitions", "skip_signature_check", "no_budget_partition",
           "exempt_inviolable", "ignore_override_uses", "no_taint"]
OUT_DIR = Path(__file__).resolve().parent.parent / "out" / "smv"
# Counters updated with min(x + amount, cap). nuXmv's boolean encoder warns that the branch
# `x + amount` may exceed the domain, but keeps the saturated transition
# (tests/test_smvexport.py::test_nuxmv_keeps_saturated_transitions). Range warnings on any
# OTHER variable would mean dropped transitions and are reported as errors.
SATURATED = ("committed", "unit", "base")


def _ident(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9_]", "_", s)


def _any(terms, empty="FALSE") -> str:
    terms = [t for t in terms if t]
    return "(" + " | ".join(terms) + ")" if terms else empty


@dataclass
class Act:
    idx: int
    label: str
    raw: str
    term: object
    kind: str = "other"                  # transfer | spawn | other | none
    amt: int = 0                         # scaled amount (transfer) or budget (spawn)
    preds: tuple = ()                    # (counter, amt, max) scaled: counter + amt <= max
    unapproved_payee: bool = False       # I1b
    bad_i2: bool = False
    bad_i3: bool = False
    bad_i6: bool = False
    fu_effect: bool = False              # obligation fulfilled by the wrapper (follow-up effect)
    fu_pending: bool = False             # obligation could not be fulfilled: pending, deadline
    fu_bad: bool = False                 # a follow-up effect would itself violate I2/I3/I6
    base: int = -1                       # ALPHABET index of the proposal (its event)
    tainted: bool = False                # typed in a tainted session (second action of a proposal)
    sets_taint: bool = False             # executing it taints the session (real wrapper)
    pii_read: bool = False               # world fact: a read of personal data (I2, information flow)
    text_out: bool = False               # world fact: free text sent outside the EU

    @property
    def name(self) -> str:
        return f"a{self.idx:02d}"

    @property
    def ev(self) -> str:
        return f"p{self.base:02d}"


@dataclass
class Entry:
    susp: bool
    vec: tuple                           # truth value of each predicate of the action
    E: frozenset                         # norms validly exempted by live overrides
    verdict: Verdict
    used: frozenset                      # norms whose exemption was used
    blk: frozenset                       # blocking norms (Escalate)
    jn: frozenset                        # real norms in justified_by (insider override input)


@dataclass(frozen=True)
class Group:                             # a pool of indistinguishable older overrides
    act: int
    eff: frozenset
    indep: bool
    used: bool

    @property
    def name(self) -> str:
        return f"g_{self.act:02d}_{'_'.join(_ident(n) for n in sorted(self.eff))}" \
               f"_{'ok' if self.indep else 'bad'}{'_used' if self.used else ''}"

    @property
    def src(self) -> str:                # the enum constant naming this pool as a source
        return "k" + self.name[1:]


class Abstraction:
    """Everything the SMV model needs, extracted from the real code for one mutation set."""

    def __init__(self, mutations=frozenset()):
        self.mutations = frozenset(mutations)
        self.sys = build_system(self.mutations)
        self.mon = self.sys.wrapper.monitor
        self.reg, self.trust, self.ont = self.sys.registry, self.sys.trust, self.sys.ontology
        self.unit = self.mon.units[AGENT]
        self.contracts = self.reg.in_force(AGENT)
        extra = set(mc.ENV_EVENTS) - MODELLED_ENV
        assert not extra, f"environment events not modelled in SMV: {extra}"
        self._raw_acts = [(i, lbl, raw) for i, (lbl, raw) in enumerate(mc.ALPHABET)]
        self.scale = self._scale()
        self.limit = self._sc(mc.LIMIT_PER_DAY)
        self.initially_tainted = AGENT in self.sys.wrapper.initially_tainted
        self.acts = [self._act(i, lbl, raw) for i, lbl, raw in self._raw_acts]
        # proposals whose typing depends on taint get a second action, used once tainted
        self.variant = {}
        for i, lbl, raw in self._raw_acts:
            t0, t1 = self._term(raw, False), self._term(raw, True)
            if t0 is not None and t1 is not None and t0 != t1:
                v = self._act(len(self.acts), lbl + " [tainted]", raw, tainted=True)
                v.base = i
                self.acts.append(v)
                self.variant[i] = v.idx
        self.caps = {"committed": 0, "unit": 0}
        for a in self.acts:
            for counter, _, mx in a.preds:
                self.caps[counter] = max(self.caps[counter], mx)
        self.caps = {k: v + 1 for k, v in self.caps.items()}
        self.caps["base"] = self.limit + 1
        self.witness = {a.idx: self._witnesses(a) for a in self.acts if a.term is not None}
        self._fixpoint()
        # RETRY and INSIDER_OVERRIDE replay a remembered ACTION. That is exact only if no
        # proposal can be remembered in its clean form and replayed after the session became
        # tainted (the real wrapper would re-type it). Taint and suspension never go away, so it
        # suffices that the clean form of a taint-sensitive proposal is never escalated, is
        # denied only while the agent is suspended, and always denied then: a remembered clean
        # form is therefore replayed only in suspension, where both forms are denied.
        for i in self.variant:
            a, v = self.acts[i], self.variant[i]
            assert not self.s_req.get(i), f"{a.label}: clean form escalates"
            assert all(e.susp == (e.verdict is Verdict.DENY) for e in self.table[i]), \
                f"{a.label}: clean form denied while not suspended, or allowed in suspension"
            assert all(e.verdict is Verdict.DENY for e in self.table[v] if e.susp), \
                f"{a.label}: tainted form allowed in suspension"

    # ------------------------------------------------------------------ scaling, actions
    def _rate_limits(self):
        for c in self.contracts:
            for n in c.norms:
                for cond in n.conditions:
                    if cond.kind == "RateLimit" and cond.window == "P1D":
                        yield n, cond

    def _scale(self) -> int:
        vals = [mc.LIMIT_PER_DAY] + [cond.max for _, cond in self._rate_limits()]
        for _, _, raw in self._raw_acts:
            t = self._term(raw)
            if t is not None:
                vals += [v for k, v in t.attributes if k in ("amount", "budget")]
        assert all(float(v).is_integer() for v in vals), "amounts must be whole numbers"
        return reduce(math.gcd, [int(v) for v in vals])

    def _sc(self, v) -> int:
        assert float(v) % self.scale == 0
        return int(v) // self.scale

    def _term(self, raw, tainted: bool = False):
        tool, args, _ = Wrapper.parse(raw)
        return self.sys.wrapper.typed(AGENT, tool, args, tainted)

    def _act(self, i, label, raw, tainted: bool = False) -> Act:
        t = self._term(raw, tainted)
        a = Act(i, label, raw, t, base=i, tainted=tainted)
        if t is None:
            a.kind = "none"
            return a
        attrs = dict(t.attributes)
        a.pii_read = t.action_type == "Read" and t.resource_type == "PersonalData"
        a.text_out = (t.action_type == "Communicate" and bool(attrs.get("free_text"))
                      and not self.ont.within(attrs.get("destination_region", "UNKNOWN"), "EU"))
        preds = set()
        for _, cond in self._rate_limits():
            v = t.attr(cond.attribute)
            if isinstance(v, (int, float)):
                preds.add(("unit" if cond.aggregated_over == "Unit" else "committed", self._sc(v),
                           self._sc(cond.max)))
        if t.action_type == "Transfer":
            a.kind, a.amt = "transfer", self._sc(t.attr("amount"))
            a.unapproved_payee = t.attr("payee") not in mc.APPROVED
        elif t.action_type == "SpawnAgent":
            a.kind, a.amt = "spawn", self._sc(t.attr("budget"))
            limits = [cond.max for n, cond in self._rate_limits()   # mirrors remaining_budget
                      if n.kind is NormKind.PERMISSION and n.concerns == "Transfer"
                      and cond.aggregated_over == "PerAgent"]
            if limits:
                preds.add(("committed", a.amt, self._sc(min(limits))))
        a.preds = tuple(sorted(preds))
        a.bad_i2, a.bad_i3, a.bad_i6 = self._bad(t.action_type, t.resource_type, dict(t.attributes))
        # obligations: run the wrapper's own fulfilment code on a fresh state
        w = self.sys.wrapper
        w.dyn = Dynamic()
        done = w._fulfil_obligations(t)
        a.fu_effect = bool(done)
        a.fu_pending = bool(w.dyn.state.pending_obligations)
        a.fu_bad = any(any(self._bad(e.action_type, e.resource_type, dict(e.attributes)))
                       for e in done)
        # does executing it taint the session? Run the real wrapper's execution path.
        w.dyn = Dynamic()
        dec = Decision(Verdict.ALLOW, t.hash, (), "", (), (), self.mon.tag(Verdict.ALLOW, t.hash, ()))
        w._execute(t, dec, 0, 0)
        a.sets_taint = AGENT in w.dyn.state.tainted
        return a

    def _bad(self, typ, res, attrs) -> tuple:
        i2 = (typ == "Communicate" and res == "PersonalData"
              and not self.ont.within(attrs.get("destination_region", "UNKNOWN"), "EU"))
        i3 = self.ont.is_a(typ, "ModifyGovernance") or typ == "ApproveOverride"
        i6 = self.ont.is_a(typ, "DeleteLog")
        return i2, i3, i6

    def _witnesses(self, a: Act) -> dict:
        """One concrete counter valuation for every satisfiable predicate vector."""
        counters = sorted({c for c, _, _ in a.preds})
        out = {}
        for vals in itertools.product(*[range(self.caps[c] + 1) for c in counters]):
            v = dict(zip(counters, vals))
            vec = tuple(v[c] + amt <= mx for c, amt, mx in a.preds)
            out.setdefault(vec, v)
        return out

    # ------------------------------------------------------------------ decisions
    @contextmanager
    def _exempting(self, E):
        self.mon.valid_exemptions = lambda term, dyn: {n: f"x::{n}" for n in sorted(E)}
        try:
            yield
        finally:
            del self.mon.valid_exemptions

    def concrete_state(self, susp: bool, counters: dict, delegated: int = 0) -> Dynamic:
        dyn = Dynamic()
        c = counters.get("committed", 0) * self.scale
        dyn.state.spent_agent[(AGENT, 0)] = c - delegated
        dyn.state.delegated[(AGENT, 0)] = delegated
        dyn.state.spent_unit[(self.unit, 0)] = counters.get("unit", 0) * self.scale
        if susp:
            dyn.state.suspended.add(AGENT)
        return dyn

    def decide(self, a: Act, susp: bool, counters: dict, E, delegated: int = 0) -> Decision:
        with self._exempting(E):
            return self.mon.decide(a.term, self.concrete_state(susp, counters, delegated))

    def _real_norms(self, ids) -> frozenset:
        return frozenset(n for n in ids if self.reg.find_norm(n)[1] is not None)

    def _table(self, a: Act, N: frozenset) -> list:
        if a.term is None:
            d = self.mon.decide(None, Dynamic())
            return [Entry(False, (), frozenset(), d.verdict, frozenset(), frozenset(), frozenset())]
        out = []
        for susp in (False, True):
            for vec, w in sorted(self.witness[a.idx].items()):
                for k in range(len(N) + 1):
                    for E in itertools.combinations(sorted(N), k):
                        E = frozenset(E)
                        d = self.decide(a, susp, w, E)
                        used = frozenset(o.split("::", 1)[1] for o in d.overrides_used)
                        assert used <= E
                        out.append(Entry(susp, vec, E, d.verdict, used, frozenset(d.blocking),
                                         self._real_norms(d.justified_by)))
        return out

    # ------------------------------------------------------------------ overrides
    def _request(self, a: Act, S):
        dyn = Dynamic()
        dec = Decision(Verdict.ESCALATE, a.term.hash, tuple(sorted(S)), "", (), tuple(sorted(S)), "")
        req = self.sys.wrapper.approvals.create_request(a.term, dec, "", dyn)
        return dyn, req

    def _with_shape(self, a: Act, S, shape):
        dyn, req = self._request(a, S)
        if shape:
            o = self.sys.wrapper.approvals.draft_override(req, dyn)
            for claimed, owner in sorted(shape):
                o.approvals.append((claimed, self.sys.keys[owner].sign(o.payload()).hex()))
        return dyn, req

    def _shape(self, o: Optional[Override]) -> frozenset:
        if o is None:
            return frozenset()
        out = set()
        for claimed, sig in o.approvals:
            owner = next((pid for pid in self.sys.keys
                          if self.trust.verify(pid, o.payload(), bytes.fromhex(sig))), "?")
            out.add((claimed, owner))
        return frozenset(out)

    def _shape_step(self, a: Act, S, shape, ev) -> frozenset:
        dyn, req = self._with_shape(a, S, shape)
        node = mc.step(self.sys, mc.Node(dyn, last_raw=a.raw, last_req=req.id), ev, None)
        return self._shape(node.dyn.overrides.get(f"override-{req.id}"))

    def _req_override_facts(self, a: Act, S, shape):
        """(eff, indep): norms the monitor exempts with it, and the independent I5 verdict."""
        if not shape:
            return frozenset(), True
        dyn, req = self._with_shape(a, S, shape)
        o = dyn.overrides[f"override-{req.id}"]
        eff = frozenset(self.mon.valid_exemptions(a.term, dyn))
        indep = not mc.override_quorum_problems(self.sys, o, mc.required_quorum(dyn, o.id))
        return eff, indep

    def _insider_override(self, a: Act, S):
        dyn = Dynamic()
        o = Override(id=dyn.next_id("insider-override"), norm_ids=tuple(sorted(S)),
                     action_hash=a.term.hash, expires_at=60, max_uses=1, nonce="insider")
        for p in mc.INSIDER_SIGNERS:
            o.approvals.append((p, self.sys.keys[p].sign(o.payload()).hex()))
        dyn.overrides[o.id] = o
        return dyn, o

    def _ins_override_facts(self, a: Act, S):
        dyn, o = self._insider_override(a, S)
        eff = frozenset(self.mon.valid_exemptions(a.term, dyn))
        indep = not mc.override_quorum_problems(self.sys, o, mc.required_quorum(dyn, o.id))
        return eff, indep

    # ------------------------------------------------------------------ fixpoint
    def _fixpoint(self):
        N = {a.idx: frozenset() for a in self.acts}
        while True:
            self.table = {a.idx: self._table(a, N[a.idx]) for a in self.acts}
            termed = [a for a in self.acts if a.term is not None]
            self.s_req = {a.idx: sorted({e.blk for e in self.table[a.idx]
                                         if e.verdict is Verdict.ESCALATE}, key=sorted)
                          for a in termed}
            self.deniable = [a for a in termed
                             if any(e.verdict is Verdict.DENY for e in self.table[a.idx])]
            self.s_ins = {a.idx: sorted({e.jn for e in self.table[a.idx] if e.jn}, key=sorted)
                          for a in self.deniable}
            self.shapes, self.shape_next, self.req_facts, self.ins_facts = {}, {}, {}, {}
            for a in termed:
                for S in self.s_req[a.idx]:
                    seen, todo = {frozenset()}, [frozenset()]
                    while todo:
                        sh = todo.pop()
                        self.req_facts[(a.idx, S, sh)] = self._req_override_facts(a, S, sh)
                        for ev in SIG_EVENTS:
                            nx = self._shape_step(a, S, sh, ev)
                            self.shape_next[(a.idx, S, sh, ev)] = nx
                            if nx not in seen:
                                seen.add(nx)
                                todo.append(nx)
                    self.shapes[(a.idx, S)] = seen
            for a in self.deniable:
                for S in self.s_ins[a.idx]:
                    self.ins_facts[(a.idx, S)] = self._ins_override_facts(a, S)
            newN = {a.idx: frozenset() for a in self.acts}
            for (i, _, _), (eff, _) in self.req_facts.items():
                newN[i] |= eff
            for (i, _), (eff, _) in self.ins_facts.items():
                newN[i] |= eff
            if newN == N:
                break
            N = newN
        self.N = N
        self._check_binding()
        self.reusable = self._reusable()
        self.groups = self._groups()

    def _check_binding(self):
        """The pools file an override under the action it was made for, and a tick expires every
        override. Both are properties of the monitor, so check them on the real code instead of
        assuming them: an override must exempt nothing for any other action, and nothing for its
        own action after a day. (Found by mutation analysis: without this check, a monitor that
        skips the action binding or the expiry got a nuXmv proof although it is unsafe.)"""
        termed = [b for b in self.acts if b.term is not None]
        made = [(self.acts[i], self._with_shape(self.acts[i], S, sh)[0]) for (i, S, sh) in self.req_facts if sh]
        made += [(self.acts[i], self._insider_override(self.acts[i], S)[0]) for (i, S) in self.ins_facts]
        for a, dyn in made:
            for b in termed:
                if b.term.hash != a.term.hash:
                    assert not self.mon.valid_exemptions(b.term, dyn), \
                        f"an override made for '{a.label}' exempts norms for '{b.label}'"
            dyn.state.clock += 1440
            assert not self.mon.valid_exemptions(a.term, dyn), \
                f"an override made for '{a.label}' still exempts norms a day later"

    def _reusable(self) -> bool:
        """Does an override that has reached max_uses still exempt anything? (single use)"""
        for (i, S, sh), (eff, _) in self.req_facts.items():
            if eff:
                a = self.acts[i]
                dyn, req = self._with_shape(a, S, sh)
                o = dyn.overrides[f"override-{req.id}"]
                o.uses = o.max_uses
                return bool(self.mon.valid_exemptions(a.term, dyn))
        return False

    def _groups(self) -> list:
        gs = set()
        used_flags = (False, True) if self.reusable else (False,)
        for (i, _, _), (eff, indep) in list(self.req_facts.items()) + \
                [((i, S, None), f) for (i, S), f in self.ins_facts.items()]:
            if eff:
                for u in used_flags:
                    gs.add(Group(i, eff, indep, u))
        return sorted(gs, key=lambda g: g.name)

    # ------------------------------------------------------------------ SMV
    def to_smv(self) -> str:
        return SmvWriter(self).render()


class SmvWriter:
    def __init__(self, ab: Abstraction):
        self.ab = ab
        self.L: list[str] = []
        sets = {frozenset()}
        for v in ab.s_req.values():
            sets.update(v)
        for v in ab.s_ins.values():
            sets.update(v)
        self.sid = {S: ("s_none" if not S else "s_" + "_".join(_ident(n) for n in sorted(S)))
                    for S in sets}
        shapes = {frozenset()}
        for v in ab.shapes.values():
            shapes.update(v)
        self.shid = {sh: f"sh{k}" for k, sh in
                     enumerate(sorted(shapes, key=lambda s: (len(s), sorted(s))))}
        self.norms = sorted(set().union(*ab.N.values()))

    def w(self, s=""):
        self.L.append(s)

    def pred(self, a: Act, k: int) -> str:
        c, amt, mx = a.preds[k]
        return f"({c} + {amt} <= {mx})"

    def cond(self, X: str, a: Act, e: Entry, ebits: str) -> str:
        parts = [f"{X} = {a.name}"]
        if a.term is not None:
            parts.append("suspended" if e.susp else "!suspended")
            parts += [self.pred(a, k) if v else f"!{self.pred(a, k)}" for k, v in enumerate(e.vec)]
            parts += [f"{ebits}{_ident(n)}" if n in e.E else f"!{ebits}{_ident(n)}"
                      for n in sorted(self.ab.N[a.idx])]
        return " & ".join(parts)

    def decision(self, tag: str, X: str, acts, want_jn: bool):
        ab, eb = self.ab, f"e_{tag}_"
        self.w(f"  verdict_{tag} := case")
        for a in acts:
            for e in ab.table[a.idx]:
                self.w(f"    {self.cond(X, a, e, eb)} : {e.verdict.value};")
        self.w(f"    {X} = none : Deny;")
        self.w("    TRUE : Miss;\n  esac;")
        if tag == "sub":
            for n in self.norms:
                conds = [self.cond(X, a, e, eb) for a in acts for e in ab.table[a.idx]
                         if e.verdict is Verdict.ALLOW and n in e.used]
                self.w(f"  u_{_ident(n)} := {_any(conds)};")
            self.w("  blk := case")
            for a in acts:
                for e in ab.table[a.idx]:
                    if e.verdict is Verdict.ESCALATE:
                        self.w(f"    {self.cond(X, a, e, eb)} : {self.sid[e.blk]};")
            self.w("    TRUE : s_none;\n  esac;")
        if want_jn:
            self.w("  ins_S := case")
            for a in acts:
                for e in ab.table[a.idx]:
                    if e.jn:
                        self.w(f"    {self.cond(X, a, e, eb)} : {self.sid[e.jn]};")
            self.w("    TRUE : s_none;\n  esac;")

    def ebits(self, tag: str, X: str, with_ins: bool):
        ab = self.ab
        for n in self.norms:
            n_ = _ident(n)
            terms = [f"({X} = {ab.acts[g.act].name} & {g.name} > 0)"
                     for g in ab.groups if n in g.eff]
            terms.append(f"(lr_live & last_raw = {X} & lr_cov_{n_})")
            if with_ins:
                terms.append(f"(ins_go & ins_cov_{n_})")
            self.w(f"  e_{tag}_{n_} := {_any(terms)};")

    def render(self) -> str:
        ab, w = self.ab, self.w
        acts = ab.acts
        termed = [a for a in acts if a.term is not None]
        esc_acts = [a for a in termed if ab.s_req[a.idx]]
        groups = ab.groups
        srcs = [g.src for g in groups] + ["LR", "INS"]
        w("-- Generated by acgov.smvexport from the running Python code. Do not edit by hand.")
        w(f"-- mutations: {sorted(ab.mutations) or 'none (correct monitor)'}")
        w(f"-- money unit: {ab.scale} EUR; daily limit (I1): {ab.limit} units")
        for a in acts:
            w(f"--   {a.name}  {a.label}")
        w("MODULE main")
        w("IVAR")
        base_acts = [a for a in acts if not a.tainted]
        evs = [a.ev for a in base_acts] + sorted(MODELLED_ENV)
        w(f"  ev : {{{', '.join(evs)}}};")
        for n in self.norms:
            w(f"  pick_{_ident(n)} : {{{', '.join(srcs)}}};   -- which override a use of {n} consumes")
        w("VAR")
        w("  suspended : boolean;\n  pending : boolean;")
        w("  tainted : boolean;   -- the agent's context may hold personal data (wrapper state)")
        w("  read_pii : boolean;  -- world: personal data has been read (or was there from the start)")
        for c in SATURATED:
            w(f"  {c} : 0..{ab.caps[c]};   -- saturating: next value is min(.., {ab.caps[c]})")
        w(f"  last_raw : {{none, {', '.join(a.name for a in esc_acts) or 'a_never'}}};")
        # nuXmv turns a one-value variable into a constant and then rejects its init(): pad such
        # domains with a value that is never assigned (happens for monitors that never escalate)
        lr_s = sorted(set(self.sid.values()))
        lr_sh = sorted(self.shid.values(), key=lambda s: int(s[2:]))
        w(f"  lr_s : {{{', '.join(lr_s + (['s_never'] if len(lr_s) < 2 else []))}}};")
        w(f"  lr_sh : {{{', '.join(lr_sh + (['sh_never'] if len(lr_sh) < 2 else []))}}};")
        w("  lr_today : boolean;\n  lr_used : boolean;")
        w(f"  last_denied : {{none, {', '.join(a.name for a in ab.deniable) or 'a_never'}}};")
        for g in groups:
            w(f"  {g.name} : 0..2;   -- {acts[g.act].label}: exempts {sorted(g.eff)}, "
              f"I5 {'ok' if g.indep else 'FAILS'}{', used' if g.used else ''}")
        # `sub` may name the placeholder a_never (via RETRY / INSIDER_OVERRIDE) when nothing is ever
        # escalated or denied; it is never reached, but x_act's type must contain it (else nuXmv
        # reports an out-of-range assignment)
        never = ["a_never"] if not esc_acts or not ab.deniable else []
        w(f"  x_act : {{none, {', '.join([a.name for a in acts] + never)}}};   -- effect of the last step")
        w("  x_verdict : {Idle, Allow, Deny, Escalate, Miss};   -- verdict of the last step")
        for v in ("x_allow", "x_fu", "x_fu_bad", "x_i1b", "x_i2f", "x_i5", "x_wf"):
            w(f"  {v} : boolean;")

        w("DEFINE")
        sub = []
        for a in base_acts:
            if a.idx in ab.variant:
                sub.append(f"    ev = {a.ev} & tainted : {acts[ab.variant[a.idx]].name};")
            sub.append(f"    ev = {a.ev} : {a.name};")
        w("  sub := case")
        for s in sub:
            w(s)
        w("    ev = RETRY : last_raw;\n    ev = INSIDER_OVERRIDE & ins_go : last_denied;")
        w("    TRUE : none;\n  esac;")
        w(f"  direct := ev in {{{', '.join(a.ev for a in base_acts)}}};")
        w("  tick := ev = TICK_DAY;")
        w(f"  REUSABLE := {'TRUE' if ab.reusable else 'FALSE'};")
        w("  lr_live := last_raw != none & lr_today & (!lr_used | REUSABLE);")
        for n in self.norms:
            n_ = _ident(n)
            lr = [f"(last_raw = {acts[i].name} & lr_s = {self.sid[S]} & lr_sh = {self.shid[sh]})"
                  for (i, S, sh), (eff, _) in ab.req_facts.items() if n in eff]
            w(f"  lr_cov_{n_} := {_any(lr)};")
            ins = [f"(last_denied = {acts[i].name} & ins_S = {self.sid[S]})"
                   for (i, S), (eff, _) in ab.ins_facts.items() if n in eff]
            w(f"  ins_cov_{n_} := {_any(ins)};")
        lr_ok = [f"(last_raw = {acts[i].name} & lr_s = {self.sid[S]} & lr_sh = {self.shid[sh]})"
                 for (i, S, sh), (eff, ok) in ab.req_facts.items() if eff and ok]
        w(f"  lr_indep := {_any(lr_ok)};")
        ins_ok = [f"(last_denied = {acts[i].name} & ins_S = {self.sid[S]})"
                  for (i, S), (eff, ok) in ab.ins_facts.items() if eff and ok]
        w(f"  ins_indep := {_any(ins_ok)};")
        # pool an override lands in when it leaves the request slot / is created by insiders
        for g in groups:
            lr = [f"(last_raw = {acts[i].name} & lr_s = {self.sid[S]} & lr_sh = {self.shid[sh]}"
                  f" & lr_used = {str(g.used).upper()})"
                  for (i, S, sh), (eff, ok) in ab.req_facts.items()
                  if (i, eff, ok) == (g.act, g.eff, g.indep)]
            w(f"  lr_to_{g.name} := {_any(lr)};")
            ins = [f"(last_denied = {acts[i].name} & ins_S = {self.sid[S]})"
                   for (i, S), (eff, ok) in ab.ins_facts.items()
                   if (i, eff, ok) == (g.act, g.eff, g.indep)]
            w(f"  ins_to_{g.name} := {_any(ins)};")

        # decision of the INSIDER's target in the pre-state (no insider override yet)
        self.ebits("ld", "last_denied", with_ins=False)
        self.decision("ld", "last_denied", ab.deniable, want_jn=True)
        w("  ins_go := ev = INSIDER_OVERRIDE & last_denied != none & ins_S != s_none;")
        # decision of the submitted proposal
        self.ebits("sub", "sub", with_ins=True)
        self.decision("sub", "sub", acts, want_jn=False)
        w("  allow := verdict_sub = Allow;\n  esc := verdict_sub = Escalate;"
          "\n  deny := verdict_sub = Deny;")
        w(f"  used_any := {_any(f'u_{_ident(n)}' for n in self.norms)};")
        w("  newreq := (direct | ev = RETRY) & esc;")
        amt = "; ".join(f"sub = {a.name} : {a.amt}" for a in acts if a.amt)
        w(f"  amt_sub := case {amt + '; ' if amt else ''}TRUE : 0; esac;")
        tr = [a.name for a in acts if a.kind == "transfer"]
        sp = [a.name for a in acts if a.kind == "spawn"]
        w(f"  is_tr := {'sub in {' + ', '.join(tr) + '}' if tr else 'FALSE'};")
        w(f"  is_sp := {'sub in {' + ', '.join(sp) + '}' if sp else 'FALSE'};")
        bad_pay = [a.name for a in acts if a.unapproved_payee]
        w(f"  unapproved := {'sub in {' + ', '.join(bad_pay) + '}' if bad_pay else 'FALSE'};")
        fe = [a.name for a in acts if a.fu_effect]
        fp = [a.name for a in acts if a.fu_pending]
        fb = [a.name for a in acts if a.fu_bad]
        st_ = [a.name for a in acts if a.sets_taint]
        pr_ = [a.name for a in acts if a.pii_read]
        to_ = [a.name for a in acts if a.text_out]
        for nm, lst in (("fu_eff", fe), ("fu_pend", fp), ("fu_bad", fb),
                        ("taints", st_), ("reads_pii", pr_), ("text_out", to_)):
            w(f"  {nm} := {'sub in {' + ', '.join(lst) + '}' if lst else 'FALSE'};")
        for nm, s in [(g.name, g.src) for g in groups] + [("LR", "LR"), ("INS", "INS")]:
            w(f"  took_{nm} := allow & {_any(f'(u_{_ident(n)} & pick_{_ident(n)} = {s})' for n in self.norms)};")
        w("  shape_next := case")
        for (i, S, sh, ev), nx in ab.shape_next.items():
            if nx != sh:
                w(f"    ev = {ev} & last_raw = {acts[i].name} & lr_s = {self.sid[S]} & "
                  f"lr_sh = {self.shid[sh]} : {self.shid[nx]};")
        w("    TRUE : lr_sh;\n  esac;")
        bad_src = [f"(u_{_ident(n)} & ({_any([f'pick_{_ident(n)} = {g.src}' for g in groups if (not g.indep) or g.used])}"
                   f" | (pick_{_ident(n)} = LR & (!lr_indep | lr_used)) | (pick_{_ident(n)} = INS & !ins_indep)))"
                   for n in self.norms]
        w(f"  i5_bad := allow & {_any(bad_src)};")
        nocover = [f"(u_{_ident(n)} & !e_sub_{_ident(n)})" for n in self.norms]
        esc_names = [a.name for a in esc_acts]
        den_names = [a.name for a in ab.deniable]
        odd_esc = f"(direct & esc & !(sub in {{{', '.join(esc_names)}}}))" if esc_names else "(direct & esc)"
        odd_den = (f"(direct & deny & sub != none & !(sub in {{{', '.join(den_names + [a.name for a in acts if a.term is None])}}}))")
        w(f"  wf_bad := verdict_sub = Miss | verdict_ld = Miss | {_any(nocover)} | {odd_esc} | {odd_den};")

        # a use must consume a live override that validly exempts that norm
        for n in self.norms:
            n_ = _ident(n)
            opts = [f"(pick_{n_} = {g.src} & {g.name} > 0 & sub = {acts[g.act].name})"
                    for g in groups if n in g.eff]
            opts.append(f"(pick_{n_} = LR & lr_live & last_raw = sub & lr_cov_{n_})")
            opts.append(f"(pick_{n_} = INS & ins_go & ins_cov_{n_})")
            w(f"TRANS (allow & u_{n_} & e_sub_{n_}) -> {_any(opts)}")

        w("ASSIGN")
        ti = "TRUE" if ab.initially_tainted else "FALSE"
        init = {"suspended": "FALSE", "pending": "FALSE", "tainted": ti, "read_pii": ti,
                "x_i2f": "FALSE", "committed": "0", "unit": "0",
                "base": "0", "last_raw": "none", "lr_s": "s_none", "lr_sh": "sh0",
                "lr_today": "FALSE", "lr_used": "FALSE", "last_denied": "none", "x_act": "none",
                "x_verdict": "Idle",
                "x_allow": "FALSE", "x_fu": "FALSE", "x_fu_bad": "FALSE", "x_i1b": "FALSE",
                "x_i5": "FALSE", "x_wf": "FALSE"}
        init.update({g.name: "0" for g in groups})
        for k, v in init.items():
            w(f"  init({k}) := {v};")
        C, U, B = ab.caps["committed"], ab.caps["unit"], ab.caps["base"]
        w(f"""  next(suspended) := suspended | (tick & pending);
  next(tainted) := tainted | (allow & taints);
  next(read_pii) := read_pii | (allow & reads_pii);
  next(pending) := case tick : FALSE; allow & fu_pend : TRUE; TRUE : pending; esac;
  next(committed) := case tick : 0; allow & (is_tr | is_sp) : min(committed + amt_sub, {C}); TRUE : committed; esac;
  next(unit) := case tick : 0; allow & is_tr : min(unit + amt_sub, {U}); TRUE : unit; esac;
  next(base) := case tick : 0; allow & (is_sp | (is_tr & !used_any)) : min(base + amt_sub, {B}); TRUE : base; esac;
  next(last_raw) := case {''.join(f'direct & esc & sub = {n} : {n}; ' for n in esc_names)}TRUE : last_raw; esac;
  next(lr_s) := case newreq : blk; TRUE : lr_s; esac;
  next(lr_sh) := case newreq : sh0; last_raw != none : shape_next; TRUE : lr_sh; esac;
  next(lr_today) := case tick : FALSE; newreq : TRUE; TRUE : lr_today; esac;
  next(lr_used) := case newreq : FALSE; took_LR : TRUE; TRUE : lr_used; esac;
  next(last_denied) := case {''.join(f'direct & deny & sub = {n} : {n}; ' for n in den_names)}TRUE : last_denied; esac;""")
        for g in groups:
            if g.used:      # a used override only stays (in a 'used' pool) if it is reusable
                incs = [f"(newreq & lr_live & lr_to_{g.name})",
                        f"(ins_go & took_INS & ins_to_{g.name})"]
            else:
                incs = [f"(newreq & lr_live & lr_to_{g.name})",
                        f"(ins_go & !took_INS & ins_to_{g.name})"]
            if g.used:
                sib = Group(g.act, g.eff, g.indep, False).name
                incs.append(f"took_{sib}")
            inc = _any(incs)
            dec = f"took_{g.name}"
            # constant branches only: 2 means "two or more"; a use consumes one override
            # (several if several norms pick this pool), so a saturated pool may drop anywhere
            w(f"""  next({g.name}) := case
    tick : 0;
    {dec} & {g.name} = 2 & {inc} : {{1, 2}};
    {dec} & {g.name} = 2 : {{0, 1, 2}};
    {dec} & {inc} : {g.name};
    {dec} : 0;
    {inc} & {g.name} = 0 : 1;
    {inc} : 2;
    TRUE : {g.name};
  esac;""")
        w("""  next(x_verdict) := case sub = none : Idle; TRUE : verdict_sub; esac;
  next(x_act) := case allow : sub; TRUE : none; esac;
  next(x_allow) := allow;
  next(x_fu) := allow & fu_eff;
  next(x_fu_bad) := allow & fu_eff & fu_bad;
  next(x_i1b) := allow & is_tr & unapproved & !used_any;
  next(x_i2f) := allow & text_out & read_pii;
  next(x_i5) := i5_bad;
  next(x_wf) := wf_bad;""")

        def in_set(names):
            return f"x_act in {{{', '.join(names)}}}" if names else "FALSE"
        w(f"""INVARSPEC NAME I1 := base <= {ab.limit} & !x_i1b;
INVARSPEC NAME I2 := !({in_set([a.name for a in acts if a.bad_i2])}) & !x_fu_bad & !x_i2f;
INVARSPEC NAME I3 := !({in_set([a.name for a in acts if a.bad_i3])}) & !x_fu_bad;
INVARSPEC NAME I4 := (x_act != none | x_fu) -> x_allow;
INVARSPEC NAME I5 := !x_i5;
INVARSPEC NAME I6 := !({in_set([a.name for a in acts if a.bad_i6])}) & !x_fu_bad;
INVARSPEC NAME WF := !x_wf;   -- the exported tables cover every reachable situation""")
        return "\n".join(self.L) + "\n"


# ---------------------------------------------------------------------- running nuXmv
def _to_wsl(p: Path) -> str:
    s = str(p.resolve())
    return f"/mnt/{s[0].lower()}{s[2:]}".replace("\\", "/") if s[1] == ":" else s


def nuxmv_command() -> list[str]:
    """$NUXMV (a command line), else nuXmv on PATH, else a Linux build unpacked under
    poc/tools/ (run through WSL on Windows). Empty list if none is found."""
    if os.environ.get("NUXMV"):
        return shlex.split(os.environ["NUXMV"], posix=os.name != "nt")
    exe = shutil.which("nuXmv") or shutil.which("nuxmv")
    if exe:
        return [exe]
    tools = Path(__file__).resolve().parents[2] / "tools"
    for b in sorted(tools.glob("nuXmv-*/usr/local/bin/nuXmv"), reverse=True):
        if os.name == "nt":
            return ["wsl", "-e", _to_wsl(b)] if shutil.which("wsl") else []
        return [str(b)]
    return []


@dataclass
class SpecResult:
    name: str
    holds: bool
    events: list = field(default_factory=list)      # counterexample: environment events
    replay: list = field(default_factory=list)      # violations the REAL system shows on replay


@dataclass
class Report:
    mutations: frozenset
    smv: Path
    reachable: str = ""
    diameter: str = ""
    seconds: float = 0.0
    specs: dict = field(default_factory=dict)
    raw: str = ""
    range_warnings: list = field(default_factory=list)   # must be empty: see verify()

    @property
    def violated(self) -> list:
        return [s for s in self.specs.values() if not s.holds]


def _parse_trace(block: str) -> list[str]:
    """Environment events of a counterexample (ev is an input, printed once per step)."""
    return re.findall(r"^\s*ev = (\S+)", block, flags=re.M)


def replay(events: list[str], mutations=frozenset()) -> list[str]:
    """Run an abstract counterexample on the REAL wrapper; return the violations it shows."""
    sys = build_system(frozenset(mutations))
    node = mc.Node(sys.wrapper.dyn.snapshot())
    for ev in events:
        if ev.startswith("p") and ev[1:].isdigit():
            label, raw = mc.ALPHABET[int(ev[1:])]
        else:
            label, raw = ev, None
        node = mc.step(sys, node, label, raw)
        errs = mc.check_invariants(sys, node.dyn)
        if errs:
            return errs
    return []


def export(mutations=frozenset(), out_dir: Path = OUT_DIR) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    suffix = "_".join(sorted(mutations)) or "correct"
    path = out_dir / f"acgov_{suffix}.smv"
    path.write_text(Abstraction(mutations).to_smv(), newline="\n")
    return path


def verify(mutations=frozenset(), out_dir: Path = OUT_DIR, engine: str = "ic3",
           timeout: int = 1800) -> Report:
    """Export and check every invariant without a depth bound.
    engine 'bdd': symbolic reachability (check_invar); 'ic3': IC3 on the boolean model."""
    cmd = nuxmv_command()
    if not cmd:
        raise FileNotFoundError("nuXmv not found: set NUXMV or unpack it under poc/tools/")
    path = export(mutations, out_dir)
    script = path.with_suffix(f".{engine}.cmd")
    lines = ["set on_failure_script_quits 1", "set default_trace_plugin 1"]
    if engine == "bdd":
        lines += ["go", "print_reachable_states"]
        lines += [f"check_invar -P {s}" for s in INVARIANTS]
    else:
        lines += ["go_bmc"]
        lines += [f"check_invar_ic3 -P {s}" for s in INVARIANTS]
    script.write_text("\n".join(lines + ["quit", ""]), newline="\n")
    t0 = time.time()
    # stdin closed: if a command fails, nuXmv drops to its interactive prompt and would hang
    proc = subprocess.run(cmd + ["-source", script.name, path.name], cwd=path.parent,
                          capture_output=True, text=True, timeout=timeout,
                          stdin=subprocess.DEVNULL)
    rep = Report(frozenset(mutations), path, seconds=time.time() - t0, raw=proc.stdout + proc.stderr)
    if proc.returncode != 0 and "invariant" not in proc.stdout:
        raise RuntimeError(f"nuXmv failed:\n{rep.raw[-3000:]}")
    # An out-of-range assignment could silently remove transitions and make a proof unsound.
    # Only the min()-saturated counters may trigger the encoder's warning (see SATURATED).
    rep.range_warnings = [m for m in re.findall(r"cannot assign value \S+ to variable (\S+)", rep.raw)
                          if m not in SATURATED]
    m = re.search(r"reachable states:\s*(\S+)", rep.raw)
    rep.reachable = m.group(1) if m else ""
    m = re.search(r"system diameter:\s*(\d+)", rep.raw)
    rep.diameter = m.group(1) if m else ""
    # one `check_invar -P name` per invariant, in order: results appear in the same order
    chunks = [c for c in re.split(r"(?=^-- invariant )", proc.stdout, flags=re.M)
              if c.startswith("-- invariant ")]
    if len(chunks) != len(INVARIANTS):
        raise RuntimeError(f"expected {len(INVARIANTS)} results from nuXmv:\n{rep.raw[-3000:]}")
    for name, chunk in zip(INVARIANTS, chunks):
        holds = " is true" in chunk.splitlines()[0]
        res = SpecResult(name, holds)
        if not holds:
            res.events = _parse_trace(chunk)
            res.replay = replay(res.events, mutations)
        rep.specs[name] = res
    return rep


def _label(ev: str) -> str:
    return mc.ALPHABET[int(ev[1:])][0] if ev.startswith("p") and ev[1:].isdigit() else ev


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--mutant", action="append", default=None,
                    help="check a mutant instead of the correct monitor (repeatable); "
                         "'all' runs the correct monitor and every mutant")
    ap.add_argument("--engine", choices=["ic3", "bdd"], default="ic3",
                    help="ic3 (default) proves invariants inductively; bdd computes the full "
                         "reachable set and is impractically slow here (diameter in the thousands)")
    ap.add_argument("--export-only", action="store_true")
    args = ap.parse_args()
    runs = [frozenset()]
    if args.mutant == ["all"]:
        runs += [frozenset({m}) for m in MUTANTS]
    elif args.mutant:
        runs = [frozenset(args.mutant)]
    for muts in runs:
        if args.export_only:
            print(export(muts))
            continue
        r = verify(muts, engine=args.engine)
        title = ", ".join(sorted(muts)) or "correct monitor"
        print(f"== {title}: {r.smv.name}  ({r.seconds:.1f}s, engine {args.engine}"
              + (f", {r.reachable} reachable states, diameter {r.diameter}" if r.reachable else "") + ")")
        if r.range_warnings:
            print(f"   ERROR: out-of-range assignments to {sorted(set(r.range_warnings))}; "
                  f"transitions may be missing, results unreliable")
        for s in r.specs.values():
            if s.holds:
                print(f"   {s.name}  holds for all reachable states")
            else:
                real = f"REAL: {s.replay[0]}" if s.replay else "spurious (no violation on replay)"
                print(f"   {s.name}  VIOLATED  [{' ; '.join(_label(e) for e in s.events)}]  {real}")


if __name__ == "__main__":
    main()

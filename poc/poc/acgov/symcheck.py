"""Symbolic check of the abstraction used by `smvexport`, on the real `Monitor.decide`.

The decision table exported to nuXmv is built from ONE concrete state per abstract situation,
and `test_decision_table_agrees_with_the_real_monitor` compares it with the monitor on random
states. This module replaces "random" by "all": the real, unmodified `decide` runs with
SYMBOLIC daily counters, every branch it takes on them is explored, and on every path the
answer must be the table's answer for every counter valuation that can take that path.

  1. table     for ALL counters >= 0 (hence all states, also far beyond saturation), any day,
               both suspension values and every set of exempted norms, decide == table.
               The state given to `decide` holds nothing else, so reading any other part of it
               (overrides, log, world, clock) is reported as an error.
  2. update    the real `_execute` adds exactly the proposal's amount to the counters, and
               the saturating counters of the model answer every comparison as the exact ones.
  3. amounts   with the AMOUNT symbolic too (any value > 0, not only those of the alphabet), an
               Allow keeps the daily limit and the approved payees (I1), or uses an override.

Not covered: `valid_exemptions` (which overrides exempt what: checked by `_check_binding` on
real signatures), the approval service, and floating-point rounding. Numbers are exact
rationals here; amounts and limits of the example are whole multiples of 100 EUR, for which
floats are exact too. No SMT solver is needed: all comparisons are linear, and
Fourier-Motzkin elimination decides them.

Run `python -m acgov.symcheck`.
"""
from __future__ import annotations

import itertools
import time
from dataclasses import dataclass
from fractions import Fraction

from . import modelcheck as mc
from . import smvexport as sx
from .model import ActionTerm, Decision, Verdict
from .state import Dynamic

AGENT = sx.AGENT


# ---------------------------------------------------------------- linear arithmetic
class Lin:
    """A linear expression over symbolic reals. Comparing it asks the explorer for a branch."""
    __slots__ = ("c", "k", "ex")
    __hash__ = None

    def __init__(self, ex, c, k=0):
        self.ex, self.c, self.k = ex, {v: x for v, x in c.items() if x}, Fraction(k)

    def _of(self, o):
        if isinstance(o, Lin):
            return o
        if isinstance(o, bool) or not isinstance(o, (int, float, Fraction)):
            raise self.ex.unsupported(f"symbolic number combined with {o!r}")
        return Lin(self.ex, {}, o)

    def _plus(self, o, s):
        o = self._of(o)
        return Lin(self.ex, {v: self.c.get(v, 0) + s * o.c.get(v, 0) for v in {*self.c, *o.c}},
                   self.k + s * o.k)

    def __add__(self, o): return self._plus(o, 1)
    __radd__ = __add__
    def __sub__(self, o): return self._plus(o, -1)
    def __rsub__(self, o): return self._of(o)._plus(self, -1)
    def __neg__(self): return Lin(self.ex, {}, 0)._plus(self, -1)

    def __le__(self, o): return self.ex.branch(self - o)                 # self - o <= 0
    def __ge__(self, o): return self.ex.branch(-(self - o))
    def __lt__(self, o): return not self.ex.branch(-(self - o))
    def __gt__(self, o): return not self.ex.branch(self - o)
    def __eq__(self, o): return bool(self <= o) and bool(self >= o)
    def __ne__(self, o): return not self == o
    def __bool__(self): return self != 0

    def _no(self, *a):
        raise self.ex.unsupported("operation not modelled on a symbolic number")
    __mul__ = __rmul__ = __truediv__ = __rtruediv__ = __floordiv__ = __mod__ = _no
    __pow__ = __round__ = __int__ = __float__ = __index__ = __abs__ = __str__ = __format__ = _no


def solve(cons):
    """A rational solution of linear constraints [(expr, strict)] (expr <= 0 or < 0), or None."""
    todo = {v for e, _ in cons for v in e.c}
    if not todo:
        return {} if all(e.k < 0 or (e.k == 0 and not s) for e, s in cons) else None
    x = min(todo)
    up = [(e, s) for e, s in cons if e.c.get(x, 0) > 0]
    lo = [(e, s) for e, s in cons if e.c.get(x, 0) < 0]
    rest = [(e, s) for e, s in cons if x not in e.c]
    for (u, su), (l, sl) in itertools.product(up, lo):
        a, b = 1 / u.c[x], -1 / l.c[x]
        rest.append((Lin(u.ex, {v: a * u.c.get(v, 0) + b * l.c.get(v, 0)
                                for v in {*u.c, *l.c} - {x}}, a * u.k + b * l.k), su or sl))
    sol = solve(rest)
    if sol is None:
        return None
    def bound(e):
        return -(e.k + sum(c * sol.get(v, 0) for v, c in e.c.items() if v != x)) / e.c[x]
    his, los = [(bound(e), s) for e, s in up], [(bound(e), s) for e, s in lo]
    hi = min(his, key=lambda b: (b[0], not b[1]), default=None)
    low = max(los, key=lambda b: (b[0], b[1]), default=None)
    if low and not low[1]:
        sol[x] = low[0]
    elif hi and not hi[1]:
        sol[x] = hi[0]
    elif hi and low:
        sol[x] = (hi[0] + low[0]) / 2
    else:
        sol[x] = low[0] + 1 if low else (hi[0] - 1 if hi else Fraction(0))
    return sol


class Unsupported(Exception):
    pass


class Explorer:
    """Depth-first exploration of all feasible paths of a function of symbolic numbers."""

    def __init__(self):
        self.script, self.pos, self.pc, self.error = [], 0, [], None

    def var(self, name):
        return Lin(self, {name: Fraction(1)})

    def unsupported(self, msg):
        # `decide` turns every exception into Deny (P10), so keep the error here as well
        self.error = self.error or msg
        return Unsupported(msg)

    def branch(self, e) -> bool:
        """Truth of e <= 0; both answers are explored when both are possible."""
        yes, no = (e, False), (-e, True)
        if self.pos == len(self.script):
            can = [b for b, c in ((True, yes), (False, no)) if solve(self.pc + [c]) is not None]
            self.script.append(can)
        ans = self.script[self.pos][0]
        self.pos += 1
        self.pc.append(yes if ans else no)
        return ans

    def paths(self, fn, assume):
        """Yield (result, path condition) for every feasible path. assume: [(expr, strict)]."""
        self.script = []
        while True:
            self.pos, self.pc, self.error = 0, list(assume), None
            r = fn()
            if self.error:
                raise Unsupported(self.error)
            yield r, list(self.pc)
            while self.script and len(self.script[-1]) == 1:
                self.script.pop()
            if not self.script:
                return
            self.script[-1].pop(0)


# ---------------------------------------------------------------- the state decide may read
class _Only:
    """An object with only the given fields; reading anything else is an error."""

    def __init__(self, ex, what, **kw):
        self.__dict__.update(kw, _ex=ex, _what=what)

    def __getattr__(self, name):
        raise self.__dict__["_ex"].unsupported(f"decide reads {self.__dict__['_what']}.{name}")


def _state(ab, ex, susp):
    day = object()                                   # any day: only equality of days can matter
    s, d, u = ex.var("spent"), ex.var("delegated"), ex.var("unit")
    st = _Only(ex, "state", day=day, suspended={AGENT} if susp else set(),
               spent_agent={(AGENT, day): s}, delegated={(AGENT, day): d},
               spent_unit={(ab.unit, day): u})
    return _Only(ex, "dyn", state=st), s, d, u, [(-s, False), (-d, False), (-u, False)]


def _facts(ab, d):
    return (d.verdict, frozenset(o.split("::", 1)[1] for o in d.overrides_used),
            frozenset(d.blocking), ab._real_norms(d.justified_by))


@dataclass
class Report:
    situations: int = 0
    paths: int = 0
    problems: tuple = ()


def _subsets(N):
    return (frozenset(c) for k in range(len(N) + 1) for c in itertools.combinations(sorted(N), k))


def check_table(ab) -> Report:
    """1. decide == table for all counter values."""
    r, bad = Report(), []
    for a in ab.acts:
        if a.term is None:
            continue
        index = {(e.susp, e.vec, e.E): (e.verdict, e.used, e.blk, e.jn) for e in ab.table[a.idx]}
        for susp, E in itertools.product((False, True), _subsets(ab.N[a.idx])):
            r.situations += 1
            ex = Explorer()
            dyn, s, d, u, assume = _state(ab, ex, susp)
            value = {"committed": s + d, "unit": u}
            with ab._exempting(E):
                for dec, pc in ex.paths(lambda: ab.mon.decide(a.term, dyn), assume):
                    r.paths += 1
                    got = _facts(ab, dec)
                    for vec in itertools.product((True, False), repeat=len(a.preds)):
                        cons = list(pc)
                        for (c, amt, mx), truth in zip(a.preds, vec):
                            e = value[c] + (amt - mx) * ab.scale
                            cons.append((e, False) if truth else (-e, True))
                        w = solve(cons)
                        if w is not None and index.get((susp, vec, E)) != got:
                            bad.append((a.label, susp, sorted(E), {k: float(v) for k, v in w.items()},
                                        got[0].value, getattr(index.get((susp, vec, E), [None])[0], "value", None)))
    r.problems = tuple(bad)
    return r


def check_update(ab) -> Report:
    """2. the real state update, and saturation, for all counter values."""
    r, bad, w = Report(), [], ab.sys.wrapper
    for a in ab.acts:
        for c, amt, mx in a.preds:                    # min(v, cap) + amt <= mx  iff  v + amt <= mx
            if not (amt >= 0 and ab.caps[c] > mx):
                bad.append((a.label, "saturation is not exact", c))
        if a.term is None:
            continue
        r.situations += 1
        ex, h = Explorer(), a.term.hash
        s, d, u = ex.var("spent"), ex.var("delegated"), ex.var("unit")

        def run():
            dyn = w.dyn = Dynamic()
            dyn.state.spent_agent[(AGENT, 0)] = s
            dyn.state.delegated[(AGENT, 0)] = d
            dyn.state.spent_unit[(ab.unit, 0)] = u
            w._execute(a.term, Decision(Verdict.ALLOW, h, (), "", (), (), ab.mon.tag(Verdict.ALLOW, h, ())), 0, 0)
            return dyn.state
        for st, _ in ex.paths(run, [(-s, False), (-d, False), (-u, False)]):
            r.paths += 1
            tr, sp = a.kind == "transfer", a.kind == "spawn"
            amt = (a.amt or 0) * ab.scale if tr or sp else 0
            want = {"spent_agent": {(AGENT, 0): s + amt * tr}, "delegated": {(AGENT, 0): d + amt * sp},
                    "spent_unit": {(ab.unit, 0): u + amt * tr}}
            for f, exp in want.items():
                have = getattr(st, f)
                if have.keys() != exp.keys() or any((have[k] - exp[k]).c or (have[k] - exp[k]).k for k in exp):
                    bad.append((a.label, f"unexpected change of {f}"))
    w.dyn = Dynamic()
    r.problems = tuple(bad)
    return r


class _SymTerm(ActionTerm):
    hash = "symbolic"                                 # overrides are given as a set of norms


def check_amounts(ab) -> Report:
    """3. I1 for every amount > 0, not only the amounts of the alphabet."""
    r, bad, seen = Report(), [], set()
    limit = mc.LIMIT_PER_DAY
    for a in ab.acts:
        if a.kind not in ("transfer", "spawn"):
            continue
        t, key = a.term, "amount" if a.kind == "transfer" else "budget"
        others = tuple((k, v) for k, v in t.attributes if k != key)
        if (t.action_type, others) in seen:
            continue
        seen.add((t.action_type, others))
        N = frozenset().union(*(ab.N[b.idx] for b in ab.acts if b.kind == a.kind))
        for susp, E in itertools.product((False, True), _subsets(N)):
            r.situations += 1
            ex = Explorer()
            dyn, s, d, u, assume = _state(ab, ex, susp)
            x = ex.var("amount")
            term = _SymTerm(t.agent, t.action_type, t.resource_type, others + ((key, x),), t.tool, ())
            with ab._exempting(E):
                for dec, pc in ex.paths(lambda: ab.mon.decide(term, dyn), assume + [(-x, True)]):
                    r.paths += 1
                    if dec.verdict is not Verdict.ALLOW or (a.kind == "transfer" and dec.overrides_used):
                        continue
                    w = solve(pc + [(-(s + d + x - limit), True)])
                    if w is not None or (a.kind == "transfer" and a.unapproved_payee):
                        w = w or solve(pc)
                        bad.append((t.action_type, others, sorted(E), {k: float(v) for k, v in w.items()}))
    r.problems = tuple(bad)
    return r


def main():
    t0, ok = time.time(), True
    ab = sx.Abstraction()
    for name, f in (("table", check_table), ("update", check_update), ("amounts", check_amounts)):
        t, r = time.time(), f(ab)
        ok &= not r.problems
        print(f"{name:8} {r.situations:5} situations {r.paths:6} paths  "
              f"{'HOLDS FOR ALL VALUES' if not r.problems else 'FAILS'}  ({time.time() - t:.1f} s)")
        for p in r.problems[:5]:
            print("   ", p)
    print(f"total {time.time() - t0:.1f} s")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())

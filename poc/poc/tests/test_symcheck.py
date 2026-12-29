"""Tests of the symbolic check (acgov/symcheck.py): it holds on the real monitor for all
amounts, and it is not vacuous: each planted error is reported."""
import pytest

from acgov import smvexport as sx
from acgov import symcheck as sc
from acgov.monitor import Monitor
from acgov.state import Dynamic
from acgov.wrapper import Wrapper

HOLDS, EXECUTE = Monitor._holds, Wrapper._execute


@pytest.fixture(scope="module")
def ab():
    return sx.Abstraction()


@pytest.mark.parametrize("check", [sc.check_table, sc.check_update, sc.check_amounts])
def test_holds_for_all_values(ab, check):
    r = check(ab)
    assert r.situations and r.paths >= r.situations
    assert r.problems == ()


def _rate_limit(rule):
    """The real `_holds`, with another rule for rate limits: rule(used, amount, max, dyn)."""
    def holds(self, c, term, dyn):
        amount = term.attr(c.attribute) if c.kind == "RateLimit" else None
        if amount is None:
            return HOLDS(self, c, term, dyn)
        st, k = dyn.state, (term.agent, dyn.state.day)
        used = (st.spent_unit.get((self.units.get(term.agent), st.day), 0.0) if c.aggregated_over == "Unit"
                else st.spent_agent.get(k, 0.0) + st.delegated.get(k, 0.0))
        return rule(used, amount, c.max, dyn)
    return holds


def test_the_planted_errors_differ_only_in_their_rule(monkeypatch):
    monkeypatch.setattr(Monitor, "_holds", _rate_limit(lambda u, a, m, d: u + a <= m))
    ab = sx.Abstraction()
    assert not any(f(ab).problems for f in (sc.check_table, sc.check_update, sc.check_amounts))


@pytest.mark.parametrize("rule", [
    pytest.param(lambda u, a, m, d: u + a < m, id="boundary"),
    pytest.param(lambda u, a, m, d: u + a <= m or u == 3700, id="one-value"),
    pytest.param(lambda u, a, m, d: u + a <= m or u + a > 1_000_000, id="wrap-around"),
    pytest.param(lambda u, a, m, d: u <= m, id="ignores-the-amount"),
])
def test_wrong_limit_is_reported_and_replays(monkeypatch, rule):
    monkeypatch.setattr(Monitor, "_holds", _rate_limit(rule))
    ab = sx.Abstraction()
    problems = sc.check_table(ab).problems
    assert problems
    # the reported numbers give the reported answer on the monitor itself, without symbols
    label, susp, E, w, got, expected = problems[0]
    dyn = Dynamic()
    dyn.state.spent_agent[(sc.AGENT, 0)] = w.get("spent", 0)
    dyn.state.delegated[(sc.AGENT, 0)] = w.get("delegated", 0)
    dyn.state.spent_unit[(ab.unit, 0)] = w.get("unit", 0)
    if susp:
        dyn.state.suspended.add(sc.AGENT)
    act = next(a for a in ab.acts if a.label == label)
    with ab._exempting(frozenset(E)):
        assert ab.mon.decide(act.term, dyn).verdict.value == got != expected


def test_reading_other_state_is_refused(monkeypatch):
    """`decide` turns exceptions into Deny, so the check must not lose this one."""
    monkeypatch.setattr(Monitor, "_holds",
                        _rate_limit(lambda u, a, m, d: u + a <= m or d.state.clock > 600))
    with pytest.raises(sc.Unsupported, match="clock"):
        sc.check_table(sx.Abstraction())


def test_unrecorded_delegation_is_reported(monkeypatch):
    def execute(self, term, decision, p_i, d_i):
        effect = EXECUTE(self, term, decision, p_i, d_i)
        if term.action_type == "SpawnAgent":
            self.dyn.state.delegated[(term.agent, self.dyn.state.day)] = 0
        return effect
    monkeypatch.setattr(Wrapper, "_execute", execute)
    assert sc.check_update(sx.Abstraction()).problems


def test_missing_budget_partition_breaks_the_limit_for_some_amount():
    problems = sc.check_amounts(sx.Abstraction(frozenset({"no_budget_partition"}))).problems
    assert problems and all(p[0] == "SpawnAgent" for p in problems)

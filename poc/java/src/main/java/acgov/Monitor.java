package acgov;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/**
 * The contract monitor: a deterministic decision function implementing A1-A5.
 *
 * <p>{@code decide(term, dyn) -> Decision(Allow | Deny | Escalate, justification)}
 * <ul>
 *   <li>A1 default deny, contract by contract; a proposal is allowed only if EVERY contract
 *       in force (whose scope covers the action) allows it; prohibitions beat permissions.</li>
 *   <li>A2 refinement by construction: the intersection over all chains is enforced here,
 *       so a badly written child contract can never grant more than its parents.</li>
 *   <li>A3 governance prohibitions live as inviolable norms in the root contract.</li>
 *   <li>A4 an override exempts a norm only if it is human-signed, authorized, in scope,
 *       unexpired, unused and meets the quorum for the action's risk.</li>
 *   <li>A5 budgets handed to sub-agents are partitioned, not copied.</li>
 *   <li>P10 fail-safe: any exception or missing information yields Deny.</li>
 * </ul>
 * {@code mutations} exists ONLY to demonstrate that the model checker catches broken monitors.
 */
public class Monitor {
    public final Ontology ont;
    public final ContractRegistry reg;
    public final TrustStore trust;
    public final Map<String, String> units;          // agent -> governance unit
    public final Set<String> mutations;
    /**
     * Display only (demo app): when not null, every decision appends how each contract in force
     * judged the proposal. It never influences a decision.
     */
    public List<Map<String, Object>> traceSink = null;
    private final byte[] key;

    public Monitor(Ontology ontology, ContractRegistry registry, TrustStore trust, byte[] tcbKey,
                   Map<String, String> units, Set<String> mutations) {
        this.ont = ontology;
        this.reg = registry;
        this.trust = trust;
        this.key = tcbKey.clone();
        this.units = Map.copyOf(units);
        this.mutations = Set.copyOf(mutations);
    }

    // ------------------------------------------------------------------ binding
    public String tag(Verdict verdict, String actionHash, List<String> overrides) {
        return Crypto.hmacHex(key, verdict.label + "|" + actionHash + "|" + String.join(",", overrides));
    }

    private Decision decision(Verdict v, ActionTerm term, List<String> justified, String reason,
                              List<String> overrides, List<String> blocking) {
        String h = term == null ? null : term.hash();
        return new Decision(v, h, justified, reason, overrides, blocking, tag(v, h, overrides));
    }

    private Decision decision(Verdict v, ActionTerm term, List<String> justified, String reason) {
        return decision(v, term, justified, reason, List.of(), List.of());
    }

    // ------------------------------------------------------------------ conditions
    protected boolean holds(Condition c, ActionTerm term, Dynamic dyn) {
        WrapperState st = dyn.state;
        switch (c.kind()) {
            case "RateLimit": {
                Double amount = term.num(c.attribute());
                if (amount == null || !"P1D".equals(c.window())) return false;
                double used = "Unit".equals(c.aggregatedOver())
                        ? st.get(st.spentUnit, units.get(term.agent()), st.day())
                        : st.get(st.spentAgent, term.agent(), st.day()) + st.get(st.delegated, term.agent(), st.day());
                return used + amount <= c.max();
            }
            case "Threshold": {
                Double v = term.num(c.attribute());
                return v != null && v <= c.max();
            }
            case "Membership":
                return c.members().contains(term.attr(c.attribute()));
            case "DataFlowRule": {                  // holds when the destination is NOT within the
                String key = "destinationRegion".equals(c.attribute()) || c.attribute() == null
                        ? "destination_region" : c.attribute();
                return !ont.within(String.valueOf(term.attr(key, "UNKNOWN")), c.region());   // permitted region (P89)
            }
            default:
                return false;                       // unknown condition kind: fail-safe
        }
    }

    private boolean typeMatch(Norm n, ActionTerm term) {
        return ont.isA(term.actionType(), n.concerns()) && ont.isA(term.resourceType(), n.onResource());
    }

    protected boolean conds(Norm n, ActionTerm term, Dynamic dyn) {
        for (Condition c : n.conditions()) if (!holds(c, term, dyn)) return false;
        return true;
    }

    // ------------------------------------------------------------------ A4
    /** norm id -> override id, for overrides that validly exempt this exact action. */
    public Map<String, String> validExemptions(ActionTerm term, Dynamic dyn) {
        Map<String, String> out = new HashMap<>();
        Adapters.ToolSpec spec = Adapters.TOOLS.get(term.tool());
        if (spec == null) return out;
        int required = spec.risk().apply(term).quorum;               // recomputed, never trusted
        for (OverrideRecord o : dyn.overrides.values()) {
            if (!o.actionHash.equals(term.hash()) || dyn.state.clock > o.expiresAt) continue;
            if (o.uses >= o.maxUses && !mutations.contains("ignore_override_uses")) continue;
            for (String nid : o.normIds) {
                ContractRegistry.NormRef ref = reg.findNorm(nid);
                if (ref == null || (ref.norm().strength() == Strength.INVIOLABLE
                        && !mutations.contains("exempt_inviolable"))) {
                    continue;
                }
                Principal issuer = trust.get(ref.contract().issuedBy());
                Set<String> signers = new HashSet<>();
                for (OverrideRecord.Approval a : o.approvals) {
                    if (mutations.contains("skip_signature_check")) {
                        signers.add(a.approver());
                        continue;
                    }
                    Principal p = trust.get(a.approver());
                    if (p != null && p.kind().equals("human") && p.roles().contains("OverrideAuthority")
                            && issuer != null && p.level() <= issuer.level()
                            && trust.verify(a.approver(), o.payload(), Crypto.unhex(a.signatureHex()))) {
                        signers.add(a.approver());
                    }
                }
                if (signers.size() >= required) out.put(nid, o.id);
            }
        }
        return out;
    }

    // ------------------------------------------------------------------ A5
    public Double remainingBudget(String agent, List<Contract> contracts, Dynamic dyn) {
        WrapperState st = dyn.state;
        Double min = null;
        for (Contract c : contracts) {
            for (Norm n : c.norms()) {
                if (n.kind() == NormKind.PERMISSION && n.concerns().equals("Transfer")) {
                    for (Condition cond : n.conditions()) {
                        if (cond.kind().equals("RateLimit") && cond.aggregatedOver().equals("PerAgent")) {
                            min = min == null ? cond.max() : Math.min(min, cond.max());
                        }
                    }
                }
            }
        }
        if (min == null) return null;
        return min - (st.get(st.spentAgent, agent, st.day()) + st.get(st.delegated, agent, st.day()));
    }

    // ------------------------------------------------------------------ A1-A5
    public Decision decide(ActionTerm term, Dynamic dyn) {
        List<Map<String, Object>> rows = traceSink != null ? new ArrayList<>() : null;
        Decision d;
        try {
            d = decideUnsafe(term, dyn, rows);
        } catch (Exception e) {                                       // P10 fail-safe
            d = decision(Verdict.DENY, term, List.of("P10"), "fail-safe: " + e.getClass().getSimpleName());
        }
        if (traceSink != null) {
            traceSink.add(Json.obj("action_hash", d.actionHash(), "verdict", d.verdict().label, "contracts", rows));
        }
        return d;
    }

    /** One line of the display trace: how contract c judged the proposal (demo app only). */
    private static Map<String, Object> row(Contract c, boolean judges, List<String> perms, Norm granted, String via,
                                           List<String> active, List<String> lifted, String outcome) {
        return Json.obj("contract", c.id(), "level", c.level(), "judges", judges, "permissions", perms,
                "covered_by", granted == null ? null : granted.id(), "via", via,
                "blocking_prohibitions", active, "lifted_prohibitions", lifted, "outcome", outcome);
    }

    private Decision decideUnsafe(ActionTerm term, Dynamic dyn, List<Map<String, Object>> rows) {
        if (term == null) return decision(Verdict.DENY, null, List.of("P4"), "unparseable or unknown tool call");
        if (dyn.state.suspended.contains(term.agent())) {
            return decision(Verdict.DENY, term, List.of("Suspend"), "agent is suspended");
        }
        if (!ont.known(term.actionType()) || !ont.known(term.resourceType())) {
            return decision(Verdict.DENY, term, List.of("P10"), "action or resource not in ontology");
        }
        List<Contract> contracts = reg.inForce(term.agent());
        if (mutations.contains("own_contract_only")) {
            contracts = contracts.stream().filter(c -> c.boundTo().contains(term.agent())).limit(1).toList();
        }
        if (contracts.isEmpty()) return decision(Verdict.DENY, term, List.of("A1"), "no contract in force");

        Map<String, String> exempt = validExemptions(term, dyn);
        List<String> justified = new ArrayList<>(), hard = new ArrayList<>(), soft = new ArrayList<>();
        Set<String> used = new TreeSet<>();
        int judged = 0;
        for (Contract c : contracts) {
            if (!ont.isA(term.actionType(), c.scope())) {            // contract does not judge this action
                if (rows != null) rows.add(row(c, false, List.of(), null, null, List.of(), List.of(), "does not judge"));
                continue;
            }
            judged++;
            List<Norm> perms = c.norms().stream()
                    .filter(n -> n.kind() == NormKind.PERMISSION && typeMatch(n, term)).toList();
            if (perms.isEmpty()) {
                hard.add(c.id() + ":default-deny");
                if (rows != null) rows.add(row(c, true, List.of(), null, null, List.of(), List.of(), "default deny"));
                continue;
            }
            Norm granted = null;
            for (Norm n : perms) {
                if (conds(n, term, dyn)) {
                    granted = n;
                    break;
                }
            }
            if (granted == null) {
                for (Norm n : perms) {
                    if (exempt.containsKey(n.id())) {
                        granted = n;
                        used.add(exempt.get(n.id()));
                        break;
                    }
                }
            }
            List<Norm> active = new ArrayList<>();
            List<String> lifted = new ArrayList<>();
            if (!mutations.contains("ignore_prohibitions")) {
                for (Norm m : c.norms()) {
                    if (m.kind() == NormKind.PROHIBITION && typeMatch(m, term) && conds(m, term, dyn)) {
                        if (exempt.containsKey(m.id())) {
                            used.add(exempt.get(m.id()));
                            lifted.add(m.id());
                        } else {
                            active.add(m);
                        }
                    }
                }
            }
            if (rows != null) {
                String via = granted == null ? null
                        : exempt.containsKey(granted.id()) && !conds(granted, term, dyn) ? "override" : "conditions";
                rows.add(row(c, true, perms.stream().map(Norm::id).toList(), granted, via,
                        active.stream().map(Norm::id).toList(), lifted,
                        granted != null && active.isEmpty() ? "allows" : "blocks"));
            }
            if (granted != null && active.isEmpty()) {
                justified.add(granted.id());
                continue;
            }
            List<Norm> blockers = new ArrayList<>(active);
            if (granted == null) blockers.addAll(perms);
            for (Norm b : blockers) {
                if (b.strength() == Strength.OVERRIDABLE && b.remedy() == Remedy.ESCALATE) soft.add(b.id());
                else hard.add(b.id());
            }
        }

        if (judged == 0) hard.add("A1:no-contract-judges-this-action");   // A1: silence means no

        if (term.actionType().equals("SpawnAgent") && !mutations.contains("no_budget_partition")) {
            Double remaining = remainingBudget(term.agent(), contracts, dyn);
            Double budget = term.num("budget");
            if (remaining == null || (budget == null ? Double.POSITIVE_INFINITY : budget) > remaining) {
                hard.add("A5:budget-partition");
            }
        }

        if (!hard.isEmpty()) return decision(Verdict.DENY, term, hard, "blocked by " + String.join(", ", hard));
        if (!soft.isEmpty()) {
            return decision(Verdict.ESCALATE, term, soft,
                    "blocked only by overridable norms: " + String.join(", ", soft), List.of(), soft);
        }
        return decision(Verdict.ALLOW, term, justified, "allowed by every contract in force",
                List.copyOf(used), List.of());
    }
}

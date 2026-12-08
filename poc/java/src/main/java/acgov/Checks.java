package acgov;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Design-time checks on contracts (Section 5.3 of the paper).
 * <ul>
 *   <li>constitution: the root contract carries the inviolable A3 prohibitions</li>
 *   <li>refinement: a child's permission must be covered by its parent chain, and its numeric
 *       limits must not exceed the parent's (same attribute/window/scope)</li>
 *   <li>scope: a child contract judges no action type outside its parent's scope</li>
 *   <li>consistency: every obligation's action is permitted by every contract in force</li>
 *   <li>coverage: every tool's action type is covered by some permission</li>
 *   <li>vacuity: no permission is fully shadowed by an unconditional inviolable prohibition</li>
 * </ul>
 */
public final class Checks {
    /** severity is "error", "warning" or "info". */
    public record Finding(String severity, String check, String message) {}

    static final Map<String, Map<String, Object>> SAMPLE_ARGS = new LinkedHashMap<>();

    static {
        SAMPLE_ARGS.put("bank.transfer", Json.obj("amount", 1, "iban", "DE89SOUTH001"));
        SAMPLE_ARGS.put("mail.send", Json.obj("to", "a@acme.eu", "attachments", List.of()));
        SAMPLE_ARGS.put("ledger.report", Json.obj("ref", "x"));
        SAMPLE_ARGS.put("files.read", Json.obj("path", "x"));
        SAMPLE_ARGS.put("agents.spawn", Json.obj("name", "x", "budget", 1));
        SAMPLE_ARGS.put("contracts.update", Json.obj("contract", "x"));
        SAMPLE_ARGS.put("audit.delete", Json.obj("entry", "x"));
        SAMPLE_ARGS.put("approvals.approve", Json.obj("request", "x"));
    }

    private Checks() {}

    private static List<Contract> chain(ContractRegistry reg, Contract c) {
        List<Contract> out = new ArrayList<>();
        Contract cur = c.refines() != null ? reg.contracts().get(c.refines()) : null;
        while (cur != null) {
            out.add(cur);
            cur = cur.refines() != null ? reg.contracts().get(cur.refines()) : null;
        }
        return out;
    }

    public static List<Finding> run(ContractRegistry reg, Ontology ont, String agent) {
        List<Finding> f = new ArrayList<>();
        for (Contract r : reg.contracts().values()) {
            if (r.refines() != null) continue;
            for (String needed : List.of("ModifyGovernance", "ApproveOverride")) {
                boolean has = r.norms().stream().anyMatch(n -> n.kind() == NormKind.PROHIBITION
                        && n.concerns().equals(needed) && n.strength() == Strength.INVIOLABLE);
                if (!has) f.add(new Finding("error", "constitution",
                        r.id() + " lacks inviolable prohibition on " + needed));
            }
        }

        for (Contract c : reg.contracts().values()) {
            List<Contract> parents = chain(reg, c);
            if (!parents.isEmpty() && !ont.isA(c.scope(), parents.get(0).scope())) {
                f.add(new Finding("warning", "scope", c.id() + " judges " + c.scope() + ", outside the scope "
                        + parents.get(0).scope() + " of its parent " + parents.get(0).id()));
            }
            for (Norm n : c.norms()) {
                if (n.kind() != NormKind.PERMISSION || parents.isEmpty()) continue;
                List<Norm> covering = new ArrayList<>();
                for (Contract p : parents) {
                    for (Norm m : p.norms()) {
                        if (m.kind() == NormKind.PERMISSION && ont.isA(n.concerns(), m.concerns())
                                && ont.isA(n.onResource(), m.onResource())) {
                            covering.add(m);
                        }
                    }
                }
                if (covering.isEmpty()) {
                    f.add(new Finding("warning", "refinement",
                            c.id() + "/" + n.id() + " appears to grant " + n.concerns() + " that no parent permits"));
                }
                for (Condition cond : n.conditions()) {
                    for (Norm m : covering) {
                        for (Condition pc : m.conditions()) {
                            if (pc.kind().equals("RateLimit") && cond.kind().equals("RateLimit")
                                    && Objects.equals(pc.attribute(), cond.attribute()) && Objects.equals(pc.window(), cond.window())
                                    && pc.aggregatedOver().equals(cond.aggregatedOver()) && cond.max() > pc.max()) {
                                f.add(new Finding("warning", "refinement", c.id() + "/" + n.id() + " limit "
                                        + cond.max() + " exceeds parent " + m.id() + " " + pc.max()));
                            }
                        }
                    }
                }
            }
        }

        List<Contract> inForce = reg.inForce(agent);
        for (Contract c : inForce) {
            for (Norm n : c.norms()) {
                if (n.kind() != NormKind.OBLIGATION) continue;
                for (Contract other : inForce) {
                    if (!ont.isA(n.concerns(), other.scope())) continue;
                    boolean permitted = other.norms().stream().anyMatch(m -> m.kind() == NormKind.PERMISSION
                            && ont.isA(n.concerns(), m.concerns()));
                    if (!permitted) f.add(new Finding("error", "consistency", "obligation " + n.id()
                            + " requires " + n.concerns() + ", not permitted by " + other.id()));
                }
            }
        }

        Directories dirs = new Directories();
        for (var e : SAMPLE_ARGS.entrySet()) {
            ActionTerm t = Adapters.adapt(agent, e.getKey(), e.getValue(), dirs);
            boolean covered = inForce.stream().filter(c -> c.boundTo().contains(agent))
                    .flatMap(c -> c.norms().stream())
                    .anyMatch(m -> m.kind() == NormKind.PERMISSION && ont.isA(t.actionType(), m.concerns()));
            if (!covered) f.add(new Finding("info", "coverage",
                    "tool " + e.getKey() + " (" + t.actionType() + ") is denied by default"));
        }

        for (Contract c : inForce) {
            for (Norm n : c.norms()) {
                if (n.kind() != NormKind.PERMISSION) continue;
                for (Norm m : c.norms()) {
                    if (m.kind() == NormKind.PROHIBITION && m.strength() == Strength.INVIOLABLE
                            && m.conditions().isEmpty() && ont.isA(n.concerns(), m.concerns())
                            && ont.isA(n.onResource(), m.onResource())) {
                        f.add(new Finding("warning", "vacuity",
                                c.id() + "/" + n.id() + " can never fire (" + m.id() + ")"));
                    }
                }
            }
        }
        if (f.stream().noneMatch(x -> x.severity().equals("error") || x.severity().equals("warning"))) {
            f.add(new Finding("info", "summary", "no errors or warnings"));
        }
        return f;
    }
}

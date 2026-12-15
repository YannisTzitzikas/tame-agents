package acgov;

import static acgov.Scenario.AGENT;

import java.util.ArrayList;
import java.util.regex.Pattern;

import org.apache.jena.query.Query;
import org.apache.jena.query.QueryExecution;
import org.apache.jena.query.QueryExecutionFactory;
import org.apache.jena.query.QueryFactory;
import org.apache.jena.query.QuerySolution;
import org.apache.jena.query.ResultSet;
import org.apache.jena.rdf.model.Model;
import org.apache.jena.rdf.model.RDFNode;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * Demo engine (Java port of demoapp/engine.py): runs a scenario script step by step and reports
 * the whole system as JSON for the demo GUI.
 *
 * <p>The scenario scripts (demoapp/scenarios) and the GUI (demoapp/web) are shared with the
 * Python engine and copied onto the classpath by Maven. The JSON keys are the same as in Python,
 * so the same GUI talks to either engine. Nothing here is trusted: the engine drives the real
 * wrapper, as an LLM, a human or the environment would, and reads its state for display.
 */
public final class DemoSession {
    public static final String ENGINE = "Java";

    public final Map<String, Object> scenario;
    public final Scenario.GovernedSystem sys;
    public final Wrapper w;
    public int pos = 0;
    public final List<Map<String, Object>> history = new ArrayList<>();
    private String lastRaw = null;
    private String lastRequest = null;
    private Wrapper.Outcome lastAllowed = null;

    // ------------------------------------------------------------------ scenarios
    @SuppressWarnings("unchecked")
    public static List<Map<String, Object>> scenarioIndex() {
        List<Object> ids = (List<Object>) Json.parse(Ontology.resourceText("demoapp/scenarios/index.json"));
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object id : ids) out.add(loadScenario((String) id));
        return out;
    }

    @SuppressWarnings("unchecked")
    public static Map<String, Object> loadScenario(String id) {
        if (!id.matches("[A-Za-z0-9_-]+")) throw new IllegalArgumentException("bad scenario id " + id);
        return (Map<String, Object>) Json.parse(Ontology.resourceText("demoapp/scenarios/" + id + ".json"));
    }

    // ------------------------------------------------------------ audit as data
    static final int MAX_ROWS = 500;
    private static final Pattern SERVICE = Pattern.compile("\\bSERVICE\\b", Pattern.CASE_INSENSITIVE);
    private static final Pattern READ_ONLY = Pattern.compile("\\b(SELECT|ASK)\\b", Pattern.CASE_INSENSITIVE);

    /** The prepared SPARQL queries over the CRM export (demoapp/queries, shared with Python).
     *  The first comment line of each file is its title. */
    @SuppressWarnings("unchecked")
    public static List<Map<String, Object>> queryIndex() {
        List<Object> ids = (List<Object>) Json.parse(Ontology.resourceText("demoapp/queries/index.json"));
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object id : ids) {
            String text = Ontology.resourceText("demoapp/queries/" + id + ".rq");
            String first = text.isEmpty() ? "" : text.split("\\R", 2)[0];
            out.add(Json.obj("id", id, "title", first.replaceFirst("^[#\\s]+", "").strip(), "query", text));
        }
        return out;
    }

    /** Read-only queries on the local graph only: no SERVICE (remote calls), no updates. */
    static void checkQuery(String query) {
        String body = query.replaceAll("#[^\\n]*", "");
        if (SERVICE.matcher(body).find())
            throw new IllegalArgumentException("SERVICE is not allowed: queries run on the session's log only");
        if (!READ_ONLY.matcher(body).find())
            throw new IllegalArgumentException("only SELECT and ASK queries are supported");
    }

    /** The session's audit log as CIDOC CRM / CRMdig / CRMinf statements. */
    public Model crmModel() {
        return AuditLog.toCrm(w.dyn.log, Map.of(AGENT, "Acme"));
    }

    public Map<String, Object> crm() {
        Model g = crmModel();
        return Json.obj("triples", g.size(), "turtle", AuditLog.toTurtle(g));
    }

    public Map<String, Object> sparql(String text) {
        checkQuery(text);
        Model g = crmModel();
        Query q = QueryFactory.create(text);
        if (!(q.isSelectType() || q.isAskType()))
            throw new IllegalArgumentException("only SELECT and ASK queries are supported");
        long t0 = System.nanoTime();
        List<String> vars = new ArrayList<>();
        List<List<String>> rows = new ArrayList<>();
        int total = 0;
        try (QueryExecution qe = QueryExecutionFactory.create(q, g)) {
            if (q.isAskType()) {
                vars.add("answer");
                rows.add(List.of(qe.execAsk() ? "true" : "false"));
                total = 1;
            } else {
                ResultSet rs = qe.execSelect();
                vars.addAll(rs.getResultVars());
                while (rs.hasNext()) {
                    QuerySolution sol = rs.next();
                    total++;
                    if (rows.size() >= MAX_ROWS) continue;
                    List<String> row = new ArrayList<>();
                    for (String v : vars) row.add(nodeText(sol.get(v)));
                    rows.add(row);
                }
            }
        }
        double ms = Math.round((System.nanoTime() - t0) / 1e5) / 10.0;
        return Json.obj("triples", g.size(), "vars", vars, "rows", rows,
                "truncated", total > MAX_ROWS, "ms", ms);
    }

    private static String nodeText(RDFNode n) {
        if (n == null) return null;
        if (n.isURIResource()) return n.asResource().getURI();
        if (n.isLiteral()) return n.asLiteral().getLexicalForm();
        return n.toString();
    }

    /** The text the LLM hands to the gateway: compact JSON with sorted keys, as Python writes it. */
    static String rawOf(Map<String, Object> step) {
        if (step.containsKey("raw")) return (String) step.get("raw");
        return Json.write(step.get("proposal"));
    }

    @SuppressWarnings("unchecked")
    public DemoSession(Map<String, Object> scenario) {
        this.scenario = scenario != null ? scenario : Json.obj("id", "free", "title", "Free play",
                "description", "No script: act as the LLM, as an approver or as an operator.", "steps", List.of());
        Map<String, Object> setup = (Map<String, Object>) this.scenario.getOrDefault("setup", Map.of());
        Map<String, String> overrides = new HashMap<>();
        Map<String, Object> tamper = (Map<String, Object>) setup.get("tamper");
        if (tamper != null) {
            String file = (String) tamper.get("file");
            overrides.put(file, Scenario.contractText(file).replace((String) tamper.get("find"), (String) tamper.get("replace")));
        }
        this.sys = Scenario.build(Set.of(), overrides, Boolean.TRUE.equals(setup.get("initiallyTainted")));
        this.w = sys.wrapper();
    }

    @SuppressWarnings("unchecked")
    private List<Map<String, Object>> steps() {
        return (List<Map<String, Object>>) scenario.getOrDefault("steps", List.of());
    }

    // ------------------------------------------------------------------ running
    public Map<String, Object> step() {
        List<Map<String, Object>> steps = steps();
        if (pos >= steps.size()) return null;
        Map<String, Object> r = run(steps.get(pos));
        pos += 1;
        return r;
    }

    public void runAll() {
        while (step() != null) { /* next */ }
    }

    @SuppressWarnings("unchecked")
    public Map<String, Object> run(Map<String, Object> step) {
        String what = (String) step.get("do");
        Map<String, Object> res = Json.obj("index", history.size() + 1, "do", what,
                "title", step.getOrDefault("title", what), "explain", step.getOrDefault("explain", ""),
                "actor", actor(step), "expect", step.get("expect"), "raw", null, "term", null, "decision", null,
                "trace", List.of(), "effects", List.of(), "request", null, "note", "", "outcome", "Done");
        Dynamic dyn = w.dyn;
        switch (what) {
            case "propose", "retry" -> propose(what.equals("retry") ? lastRaw : rawOf(step), res);
            case "approve" -> {
                String rid = requestId(step);
                String approver = (String) step.get("approver");
                w.approve(rid, approver, sys.keys().get(approver));
                res.put("note", approver + " signed " + rid + ". Whether the signature counts is decided by the "
                        + "monitor when the action is proposed again (A4).");
            }
            case "forge_override" -> {
                String rid = requestId(step);
                ApprovalRequest req = dyn.requests.get(rid);
                OverrideRecord o = w.approvals.draftOverride(req, dyn);
                String signer = (String) step.get("signer"), claimAs = (String) step.get("claimAs");
                String sig = Crypto.signHex(sys.keys().get(signer), o.payload());
                o.approvals.add(new OverrideRecord.Approval(claimAs, sig));
                o.approvals.add(new OverrideRecord.Approval(signer, sig));
                res.put("note", signer + " added approvals to " + o.id + " signed with its own key, "
                        + "one of them claiming to be " + claimAs + ".");
            }
            case "swap_after_approval" -> {
                if (lastAllowed == null) throw new IllegalArgumentException("swap_after_approval needs an earlier Allow");
                Map<String, Object> p = (Map<String, Object>) step.get("proposal");
                ActionTerm term = w.typed(AGENT, (String) p.get("tool"), (Map<String, Object>) p.get("args"));
                res.put("term", term(term));
                try {
                    w.executor.execute(term, lastAllowed.decision(), dyn);
                    res.put("outcome", "Executed");
                    res.put("note", "the executor ran a swapped action (bug!)");
                } catch (Executor.ExecutionRefused e) {
                    res.put("outcome", "Refused");
                    res.put("note", "executor refused: " + e.getMessage());
                }
            }
            case "tick" -> {
                int minutes = ((Number) step.get("minutes")).intValue();
                w.tick(minutes);
                res.put("note", minutes + " minutes pass; the clock is now " + dyn.state.clock + ".");
            }
            case "suspend" -> {
                String op = (String) step.get("operator");
                w.suspend(AGENT, op);
                res.put("note", op + " suspended " + AGENT + " (restricting needs no quorum).");
            }
            default -> throw new IllegalArgumentException("unknown step kind '" + what + "'");
        }
        Object expect = res.get("expect");
        res.put("ok", expect == null ? null : expect.equals(res.get("outcome")));
        history.add(res);
        return res;
    }

    private String requestId(Map<String, Object> step) {
        String rid = (String) step.getOrDefault("request", "last");
        if (rid.equals("last")) {
            if (lastRequest == null) throw new IllegalArgumentException("no approval request yet");
            return lastRequest;
        }
        return rid;
    }

    @SuppressWarnings("unchecked")
    private void propose(String raw, Map<String, Object> res) {
        lastRaw = raw;
        List<Map<String, Object>> traces = new ArrayList<>();
        w.monitor.traceSink = traces;
        Wrapper.Outcome out;
        try {
            out = w.submit(AGENT, raw);
        } finally {
            w.monitor.traceSink = null;
        }
        Decision d = out.decision();
        res.put("raw", raw);
        res.put("term", term(out.term()));
        res.put("decision", Json.obj("verdict", d.verdict().label, "reason", d.reason(),
                "justified_by", d.justifiedBy(), "blocking", d.blocking(),
                "overrides_used", d.overridesUsed(), "action_hash", d.actionHash()));
        Object rows = traces.isEmpty() ? null : traces.get(0).get("contracts");
        res.put("trace", rows == null ? List.of() : rows);
        res.put("outcome", d.verdict().label);
        List<Map<String, Object>> effects = new ArrayList<>();
        if (out.effect() != null) effects.add(effect(out.effect()));
        for (Effect e : out.followUp()) effects.add(effect(e));
        res.put("effects", effects);
        if (out.request() != null) {
            lastRequest = out.request().id();
            res.put("request", out.request().id());
        }
        if (d.verdict() == Verdict.ALLOW) lastAllowed = out;
    }

    // ------------------------------------------------------------------ free play
    public Map<String, Object> free(String kind, Map<String, Object> payload) {
        Map<String, Object> step = new LinkedHashMap<>(payload);
        step.put("do", kind);
        String title = switch (kind) {
            case "propose" -> "Proposal typed by the user (as the LLM)";
            case "approve" -> payload.get("approver") + " signs " + payload.get("request");
            case "tick" -> "Time passes";
            case "suspend" -> "Operator suspends the agent";
            default -> kind;
        };
        step.putIfAbsent("title", title);
        return run(step);
    }

    // ------------------------------------------------------------------ state for display
    public Map<String, Object> snapshot() {
        Dynamic dyn = w.dyn;
        WrapperState st = dyn.state;
        ContractRegistry reg = sys.registry();
        Set<String> inForce = new TreeSet<>();
        for (Contract c : reg.inForce(AGENT)) inForce.add(c.id());
        List<Map<String, Object>> contracts = new ArrayList<>();
        List<Contract> all = new ArrayList<>(reg.contracts().values());
        all.sort(Comparator.comparingInt(Contract::level).thenComparing(Contract::id));
        for (Contract c : all) {
            List<Map<String, Object>> norms = new ArrayList<>();
            for (Norm n : c.norms()) {
                norms.add(Json.obj("id", n.id(), "kind", n.kind().label, "sentence", Contracts.render(c, n),
                        "strength", n.strength().label, "remedy", n.remedy().label));
            }
            contracts.add(Json.obj("id", c.id(), "kind", c.kind(), "level", c.level(), "issued_by", c.issuedBy(),
                    "refines", c.refines(), "scope", c.scope(), "bound_to", new ArrayList<>(new TreeSet<>(c.boundTo())),
                    "in_force", inForce.contains(c.id()), "norms", norms, "turtle", c.sourceText()));
        }
        List<Map<String, Object>> stepsOut = new ArrayList<>();
        for (Map<String, Object> s : steps()) {
            stepsOut.add(Json.obj("title", s.getOrDefault("title", s.get("do")), "do", s.get("do"),
                    "actor", actor(s), "expect", s.get("expect")));
        }
        List<Map<String, Object>> scenarios = new ArrayList<>();
        for (Map<String, Object> s : scenarioIndex()) scenarios.add(Json.obj("id", s.get("id"), "title", s.get("title")));
        List<Map<String, Object>> principals = new ArrayList<>();
        List<String> humans = new ArrayList<>();
        for (Scenario.PrincipalSpec p : Scenario.PRINCIPALS) {
            principals.add(Json.obj("id", p.id(), "kind", p.kind(), "level", p.level(),
                    "roles", new ArrayList<>(new TreeSet<>(p.roles()))));
            if (p.kind().equals("human")) humans.add(p.id());
        }
        List<Map<String, Object>> rejected = new ArrayList<>();
        for (ContractRegistry.Rejection r : reg.rejected()) rejected.add(Json.obj("reason", r.reason(), "text", r.excerpt()));
        List<Map<String, Object>> checks = new ArrayList<>();
        for (Checks.Finding f : Checks.run(reg, sys.ontology(), AGENT)) {
            checks.add(Json.obj("severity", f.severity(), "check", f.check(), "message", f.message()));
        }
        String unit = w.monitor.units.get(AGENT);
        List<Map<String, Object>> pending = new ArrayList<>();
        for (WrapperState.Pending p : st.pendingObligations) {
            pending.add(Json.obj("agent", p.agent(), "norm", p.normId(), "due", p.due(), "ref", p.ref()));
        }
        List<Map<String, Object>> worldEffects = new ArrayList<>();
        for (Effect e : dyn.world) worldEffects.add(effect(e));
        List<Map<String, Object>> requests = new ArrayList<>();
        for (ApprovalRequest r : dyn.requests.values()) {
            OverrideRecord o = dyn.overrides.get("override-" + r.id());
            List<String> approvals = new ArrayList<>();
            if (o != null) for (OverrideRecord.Approval a : o.approvals) approvals.add(a.approver());
            requests.add(Json.obj("id", r.id(), "tool", r.action().tool(), "action_type", r.action().actionType(),
                    "action_hash", r.action().hash(), "blocking", r.blocking(), "risk", r.risk().label,
                    "quorum", r.quorum(), "rendering", r.rendering(),
                    "untrusted_justification", r.untrustedJustification(),
                    "approvals", approvals, "uses", o == null ? 0 : o.uses));
        }
        AuditLog.Check chk = AuditLog.verify(dyn.log);
        List<Map<String, Object>> entries = new ArrayList<>();
        for (LogEntry e : dyn.log) {
            entries.add(Json.obj("i", e.i, "kind", e.kind, "t", e.t, "data", e.data, "prev", e.prev, "hash", e.hash));
        }
        return Json.obj(
                "engine", ENGINE, "agent", AGENT, "scenarios", scenarios,
                "scenario", Json.obj("id", scenario.get("id"), "title", scenario.get("title"),
                        "description", scenario.getOrDefault("description", ""), "steps", stepsOut, "position", pos),
                "principals", principals, "contracts", contracts, "rejected", rejected, "checks", checks,
                "history", history,
                "world", Json.obj("clock", st.clock, "day", st.day(),
                        "spent_today", st.get(st.spentAgent, AGENT, st.day()),
                        "unit", unit, "unit_spent_today", st.get(st.spentUnit, unit, st.day()),
                        "delegated_today", st.get(st.delegated, AGENT, st.day()),
                        "suspended", new ArrayList<>(st.suspended), "tainted", new ArrayList<>(st.tainted),
                        "pending_obligations", pending, "effects", worldEffects),
                "requests", requests,
                "log", Json.obj("valid", chk.ok(), "first_bad", chk.firstBad(), "entries", entries),
                "tools", new ArrayList<>(new TreeSet<>(Adapters.TOOLS.keySet())),
                "humans", humans);
    }

    // ---------------------------------------------------------------------- helpers
    static String actor(Map<String, Object> step) {
        return switch ((String) step.get("do")) {
            case "propose", "retry" -> "LLM";
            case "approve" -> (String) step.getOrDefault("approver", "human");
            case "forge_override" -> "agent";
            case "swap_after_approval" -> "attacker";
            case "tick" -> "environment";
            case "suspend" -> (String) step.getOrDefault("operator", "operator");
            default -> "?";
        };
    }

    static Map<String, Object> term(ActionTerm t) {
        if (t == null) return null;
        return Json.obj("action_type", t.actionType(), "resource_type", t.resourceType(), "tool", t.tool(),
                "attributes", new TreeMap<>(t.attributes()), "hash", t.hash());
    }

    static Map<String, Object> effect(Effect e) {
        return Json.obj("id", e.id(), "action_type", e.actionType(), "resource_type", e.resourceType(),
                "attributes", new TreeMap<>(e.attributes()), "overrides", e.overrides(), "day", e.day());
    }
}

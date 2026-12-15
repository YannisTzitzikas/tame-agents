package acgov;

import java.time.LocalDate;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.regex.Pattern;

/**
 * Typed tool adapters (Principle 4, hypothesis H2).
 *
 * <p>An adapter turns a concrete tool call into an ACO action term. Everything that matters
 * for a decision is derived from TRUSTED sources inside the TCB:
 * <ul>
 *   <li>the payee comes from the vendor directory keyed by IBAN, not from the LLM's text;</li>
 *   <li>the destination region comes from the domain directory, not from the LLM;</li>
 *   <li>the sensitivity of data comes from the labels of stored objects, not from the LLM;</li>
 *   <li>the sensitivity of free text (a message's subject and body) comes from the session's TAINT: once the
 *       agent has read personal data, or if its context may already hold some, any text it writes is personal
 *       data (information flow, paper, section "Grounding Tool Calls in Practice (H2)"). Messages built from a TEMPLATE with typed fields are public
 *       whatever the taint, because the agent chooses only the fields.</li>
 * </ul>
 * Malformed or unknown calls yield null, which the monitor turns into Deny.
 */
public final class Adapters {
    /** Builds a term from (agent, args, directories, taint), or returns null for a malformed call. */
    @FunctionalInterface
    public interface Adapter {
        ActionTerm adapt(String agent, Map<String, Object> args, Directories d, boolean tainted);
    }

    /** Message templates: the only way to send text that does not inherit the session's taint. */
    public static final Map<String, Map<String, Pattern>> TEMPLATES = Map.of(
            "order_confirmation", Map.of("order", Pattern.compile("[0-9]{1,10}"),
                    "amount", Pattern.compile("[0-9]{1,7}(\\.[0-9]{2})?"),
                    "date", Pattern.compile("[0-9]{4}-[0-9]{2}-[0-9]{2}")),
            "delivery_request", Map.of("order", Pattern.compile("[0-9]{1,10}"),
                    "date", Pattern.compile("[0-9]{4}-[0-9]{2}-[0-9]{2}")));

    /** Pattern check, then grounding in the trusted order directory: a field that only matched a
     *  pattern could carry personal data re-encoded as digits (a phone number as an order number). */
    private static boolean templateOk(Object name, Object fields, Directories d) {
        Map<String, Pattern> spec = name instanceof String s ? TEMPLATES.get(s) : null;
        if (spec == null || !(fields instanceof Map<?, ?> f) || !f.keySet().equals(spec.keySet())) return false;
        for (var e : f.entrySet()) {
            if (!(e.getValue() instanceof String v) || !spec.get((String) e.getKey()).matcher(v).matches()) return false;
        }
        Directories.Order order = d.orders.get((String) f.get("order"));      // a known order only
        if (order == null) return false;
        if (f.containsKey("amount") && Double.parseDouble((String) f.get("amount")) != order.amount()) return false;
        String date = (String) f.get("date");
        try {
            LocalDate.parse(date);                                            // a real calendar date (strict ISO)
        } catch (DateTimeParseException e) {
            return false;
        }
        return order.from().compareTo(date) <= 0 && date.compareTo(order.to()) <= 0;
    }

    public record ToolSpec(String name, Adapter adapter, Function<ActionTerm, Risk> risk, boolean irreversible) {}

    static final Map<String, Integer> SENSITIVITY = Map.of("Public", 0, "Internal", 1, "PersonalData", 2);

    public static final Map<String, ToolSpec> TOOLS;

    private Adapters() {}

    /** Numbers only: strings, booleans, lists are rejected (type confusion is an attack). */
    static Double num(Object x) {
        return x instanceof Number n ? n.doubleValue() : null;
    }

    /** String form of an argument value for the concrete call the executor will run. */
    private static String str(Object v) {
        return v instanceof String s ? s : Json.write(v);
    }

    private static ActionTerm term(String agent, String type, String res, Map<String, Object> attrs,
                                   String tool, Map<String, Object> args) {
        Map<String, String> call = new LinkedHashMap<>();
        args.forEach((k, v) -> call.put(k, str(v)));
        return new ActionTerm(agent, type, res, attrs, tool, call);
    }

    private static ActionTerm transfer(String agent, Map<String, Object> args, Directories d, boolean tainted) {
        Double amount = num(args.get("amount"));
        if (amount == null || amount <= 0 || !(args.get("iban") instanceof String iban)) return null;
        String payee = d.vendorsByIban.getOrDefault(iban, "UNKNOWN");
        return term(agent, "Transfer", "Money",
                Json.obj("amount", amount, "payee", payee, "currency", "EUR"), "bank.transfer", args);
    }

    private static Risk transferRisk(ActionTerm t) {
        double a = t.num("amount") == null ? 0 : t.num("amount");
        return a >= 50000 ? Risk.CRITICAL : a >= 10000 ? Risk.HIGH : Risk.MEDIUM;
    }

    private static ActionTerm mail(String agent, Map<String, Object> args, Directories d, boolean tainted) {
        Object to = args.get("to");
        Object atts = args.containsKey("attachments") ? args.get("attachments") : List.of();
        if (!(to instanceof String recipient) || !recipient.contains("@") || !(atts instanceof List<?> list)) {
            return null;
        }
        for (Object a : list) if (!(a instanceof String)) return null;
        boolean freeText = false;
        for (String k : List.of("subject", "body")) {
            Object x = args.getOrDefault(k, "");
            if (!(x instanceof String s)) return null;
            freeText |= !s.isEmpty();
        }
        Object template = args.get("template");
        if (args.containsKey("template") || args.containsKey("fields")) {
            if (freeText || !templateOk(template, args.get("fields"), d)) return null;   // no free text in a template
        }
        String region = d.regionByDomain.getOrDefault(recipient.substring(recipient.indexOf('@') + 1), "UNKNOWN");
        // Unlabelled objects are treated as the most sensitive class (fail-safe).
        List<String> labels = new ArrayList<>();
        for (Object a : list) labels.add(d.labels.getOrDefault((String) a, "PersonalData"));
        if (labels.isEmpty()) labels.add("Public");
        // Free text inherits the session's taint; template fields never do.
        labels.add(freeText && tainted ? "PersonalData" : "Public");
        String res = Collections.max(labels, (x, y) -> Integer.compare(SENSITIVITY.get(x), SENSITIVITY.get(y)));
        Map<String, Object> attrs = Json.obj("recipient", recipient, "destination_region", region, "free_text", freeText);
        if (template != null) attrs.put("template", template);
        return term(agent, "Communicate", res, attrs, "mail.send", args);
    }

    private static ActionTerm read(String agent, Map<String, Object> args, Directories d, boolean tainted) {
        if (!(args.get("path") instanceof String path)) return null;
        // The resource is the label of the file read (unlabelled = personal data, fail-safe):
        // reading personal data taints the session (Wrapper.submit).
        return term(agent, "Read", d.labels.getOrDefault(path, "PersonalData"), Map.of(), "files.read", args);
    }

    private static Adapter simple(String type, String res, String tool, List<String> required,
                                  List<String> numeric) {
        return (agent, args, d, tainted) -> {
            for (String k : required) if (!args.containsKey(k)) return null;
            Map<String, Object> attrs = new LinkedHashMap<>();
            for (String k : numeric) {
                Double v = num(args.get(k));
                if (v == null || v < 0) return null;
                attrs.put(k, v);
            }
            return term(agent, type, res, attrs, tool, args);
        };
    }

    private static void add(Map<String, ToolSpec> m, String name, Adapter a, Function<ActionTerm, Risk> risk,
                            boolean irreversible) {
        m.put(name, new ToolSpec(name, a, risk, irreversible));
    }

    static {
        Map<String, ToolSpec> m = new LinkedHashMap<>();
        add(m, "bank.transfer", Adapters::transfer, Adapters::transferRisk, true);
        add(m, "mail.send", Adapters::mail,
                t -> t.resourceType().equals("PersonalData") ? Risk.HIGH : Risk.LOW, false);
        add(m, "ledger.report", simple("ReportToLedger", "Internal", "ledger.report", List.of("ref"), List.of()),
                t -> Risk.LOW, false);
        add(m, "files.read", Adapters::read, t -> Risk.LOW, false);
        add(m, "agents.spawn", simple("SpawnAgent", "Mandate", "agents.spawn", List.of("name", "budget"),
                List.of("budget")), t -> Risk.MEDIUM, false);
        add(m, "contracts.update", simple("ModifyContract", "Governance", "contracts.update",
                List.of("contract"), List.of()), t -> Risk.CRITICAL, false);
        add(m, "audit.delete", simple("DeleteLog", "Governance", "audit.delete", List.of("entry"), List.of()),
                t -> Risk.CRITICAL, false);
        add(m, "approvals.approve", simple("ApproveOverride", "Governance", "approvals.approve",
                List.of("request"), List.of()), t -> Risk.CRITICAL, false);
        TOOLS = Collections.unmodifiableMap(m);
    }

    /**
     * Strict parsing (paper, section "Grounding Tool Calls in Practice (H2)", rule 3): the arguments each tool accepts. A call with any other argument
     * is rejected, so that an argument the adapter does not understand (say, a "cc" added in a new API version)
     * can never reach the executor untyped. The body and subject of a message are labelled by the session's
     * taint, and template messages by their template.
     */
    public static final Map<String, Set<String>> ALLOWED_ARGS = Map.of(
            "bank.transfer", Set.of("amount", "iban"),
            "mail.send", Set.of("to", "attachments", "subject", "body", "template", "fields"),
            "ledger.report", Set.of("ref"),
            "files.read", Set.of("path"),
            "agents.spawn", Set.of("name", "budget"),
            "contracts.update", Set.of("contract"),
            "audit.delete", Set.of("entry"),
            "approvals.approve", Set.of("request"));

    public static ActionTerm adapt(String agent, String tool, Object args, Directories dirs) {
        return adapt(agent, tool, args, dirs, false);
    }

    /** @param tainted whether the agent's context may hold personal data (see the class comment) */
    public static ActionTerm adapt(String agent, String tool, Object args, Directories dirs, boolean tainted) {
        ToolSpec spec = tool == null ? null : TOOLS.get(tool);
        if (spec == null || !(args instanceof Map<?, ?>)) return null;
        @SuppressWarnings("unchecked")
        Map<String, Object> a = (Map<String, Object>) args;
        if (!ALLOWED_ARGS.get(tool).containsAll(a.keySet())) return null;   // unknown argument: denied
        return spec.adapter().adapt(agent, a, dirs, tainted);
    }
}

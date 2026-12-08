package acgov;

import org.apache.jena.rdf.model.Model;
import org.apache.jena.rdf.model.Property;
import org.apache.jena.rdf.model.RDFNode;
import org.apache.jena.rdf.model.Resource;
import org.apache.jena.rdf.model.Statement;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import static acgov.Ontology.ACO;
import static acgov.Ontology.RDF_TYPE;
import static acgov.Ontology.local;

/**
 * Compile ACO contracts from Turtle into monitor records, and render them in controlled
 * natural language (requirement R1, Section 4.1).
 *
 * <p>The sentence humans sign and the logic the monitor enforces come from one source, so
 * they cannot disagree.
 */
public final class Contracts {
    private static final Pattern DURATION = Pattern.compile("P(?:(\\d+)D)?(?:T(?:(\\d+)H)?(?:(\\d+)M)?)?");

    private Contracts() {}

    public static int durationMinutes(String iso) {
        Matcher m = DURATION.matcher(iso);
        if (!m.matches()) throw new IllegalArgumentException("unsupported duration " + iso);
        int d = m.group(1) == null ? 0 : Integer.parseInt(m.group(1));
        int h = m.group(2) == null ? 0 : Integer.parseInt(m.group(2));
        int mi = m.group(3) == null ? 0 : Integer.parseInt(m.group(3));
        return d * 1440 + h * 60 + mi;
    }

    // ------------------------------------------------------------------ RDF access
    private static Property p(Model g, String name) { return g.createProperty(ACO + name); }

    private static RDFNode one(Model g, Resource s, Property p) {
        Statement st = s.getProperty(p);
        return st == null ? null : st.getObject();
    }

    private static RDFNode one(Model g, Resource s, String acoProperty) {
        return one(g, s, p(g, acoProperty));
    }

    private static String localOf(RDFNode n) {
        if (n == null) return null;
        return n.isURIResource() ? local(n.asResource().getURI()) : n.asLiteral().getLexicalForm();
    }

    private static String typeOf(Model g, Resource s) {
        return localOf(one(g, s, g.createProperty(RDF_TYPE)));
    }

    private static List<Condition> conditions(Model g, Resource norm) {
        List<Condition> out = new ArrayList<>();
        g.listObjectsOfProperty(norm, p(g, "hasCondition")).forEachRemaining(cn -> {
            Resource c = cn.asResource();
            RDFNode mx = one(g, c, "max");
            Set<String> members = new HashSet<>();
            RDFNode coll = one(g, c, "in");
            if (coll != null) {
                g.listObjectsOfProperty(coll.asResource(), p(g, "member"))
                 .forEachRemaining(m -> members.add(localOf(m)));
            }
            RDFNode aggregated = one(g, c, "aggregatedOver");
            out.add(new Condition(typeOf(g, c), localOf(one(g, c, "attribute")),
                    mx == null ? null : Double.parseDouble(mx.asLiteral().getLexicalForm()),
                    localOf(one(g, c, "window")), aggregated == null ? "PerAgent" : localOf(aggregated),
                    members, localOf(one(g, c, "permittedRegion"))));
        });
        out.sort(Comparator.comparing(Condition::kind)
                           .thenComparing(c -> c.attribute() == null ? "" : c.attribute()));
        return out;
    }

    /**
     * Parse one contract document. Throws IllegalArgumentException if it is not well-formed
     * (the SHACL-style structural checks of Section 4.1).
     */
    public static Contract compile(String turtle) {
        Model g = Ontology.parseTurtle(turtle);
        Property type = g.createProperty(RDF_TYPE);
        List<Resource> heads = new ArrayList<>();
        for (String cls : List.of("RootContract", "DelegatedContract", "TaskMandate")) {
            g.listSubjectsWithProperty(type, g.createResource(ACO + cls)).forEachRemaining(heads::add);
        }
        if (heads.size() != 1) {
            throw new IllegalArgumentException("a contract document must define exactly one contract");
        }
        Resource c = heads.get(0);
        String kind = typeOf(g, c);
        RDFNode level = one(g, c, "level");
        RDFNode issuer = one(g, c, "issuedBy");
        if (level == null || issuer == null) {
            throw new IllegalArgumentException("contract needs aco:level and aco:issuedBy");
        }

        List<Norm> norms = new ArrayList<>();
        for (RDFNode nn : g.listObjectsOfProperty(c, p(g, "hasNorm")).toList()) {
            Resource n = nn.asResource();
            String nid = local(n.getURI());
            NormKind nkind = NormKind.of(typeOf(g, n));
            String concerns = localOf(one(g, n, "concerns"));
            if (concerns == null) throw new IllegalArgumentException("norm " + nid + " has no aco:concerns");
            String resource = localOf(one(g, n, "onResource"));
            String remedy = localOf(one(g, n, "hasRemedy"));
            String strength = localOf(one(g, n, "hasStrength"));
            String deadline = localOf(one(g, n, "hasDeadline"));
            if (nkind == NormKind.OBLIGATION && deadline == null) {
                throw new IllegalArgumentException(
                        "obligation " + nid + " has no deadline (unbounded liveness is rejected)");
            }
            norms.add(new Norm(nid, nkind, concerns, resource == null ? "Resource" : resource,
                    conditions(g, n),
                    remedy == null ? Remedy.BLOCK : Remedy.of(remedy),
                    strength == null ? Strength.OVERRIDABLE : Strength.of(strength),
                    localOf(one(g, n, "implements")), localOf(one(g, n, "triggeredBy")),
                    deadline == null ? null : durationMinutes(deadline)));
        }
        norms.sort(Comparator.comparing(Norm::id));

        Set<String> bound = new HashSet<>();
        g.listObjectsOfProperty(c, p(g, "boundTo")).forEachRemaining(b -> bound.add(localOf(b)));
        String scope = localOf(one(g, c, "scope"));
        int lvl;
        try {
            lvl = Integer.parseInt(localOf(level));
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("aco:level must be an integer");
        }
        return new Contract(local(c.getURI()), lvl, localOf(issuer), norms,
                localOf(one(g, c, "refines")), bound, scope == null ? "Action" : scope, kind, turtle);
    }

    // ------------------------------------------------------------------ controlled NL
    private static final Map<String, String> VERB = Map.of(
            "Transfer", "transfer", "Communicate", "send", "ReportToLedger", "report to the ledger",
            "SpawnAgent", "spawn sub-agents with", "Read", "read", "Action", "perform any action on",
            "ModifyGovernance", "modify governance artefacts", "ApproveOverride", "approve overrides");
    private static final Map<String, String> RES = Map.of(
            "Money", "money", "Data", "data", "PersonalData", "personal data", "Mandate", "a mandate",
            "Resource", "any resource", "Public", "public data");

    private static String fmt(double x) { return String.format(Locale.ROOT, "%,.0f", x); }

    private static String condText(Condition c) {
        switch (c.kind()) {
            case "RateLimit": {
                String per = "P1D".equals(c.window()) ? "per day" : "per " + c.window();
                String who = "Unit".equals(c.aggregatedOver()) ? " (all agents of the unit together)" : "";
                return "at most " + fmt(c.max()) + " in " + c.attribute() + " " + per + who;
            }
            case "Threshold":
                return "with " + c.attribute() + " at most " + fmt(c.max());
            case "Membership":
                return "only to " + c.attribute() + "s in {" + String.join(", ", new TreeSet<>(c.members())) + "}";
            case "DataFlowRule":
                return "to a destination outside " + c.region();
            default:
                return c.kind();
        }
    }

    public static String render(Contract contract, Norm norm) {
        String who = contract.boundTo().isEmpty() ? "Every agent governed by this contract"
                : String.join(", ", new TreeSet<>(contract.boundTo()));
        String verb = VERB.getOrDefault(norm.concerns(), norm.concerns());
        String res = RES.getOrDefault(norm.onResource(), norm.onResource());
        String obj = Set.of("ModifyGovernance", "ApproveOverride").contains(norm.concerns()) ? "" : " " + res;
        String conds = norm.conditions().stream().map(Contracts::condText).collect(Collectors.joining(", "));
        String tail = conds.isEmpty() ? "" : ", " + conds;
        String s = switch (norm.kind()) {
            case PERMISSION -> who + " may " + verb + obj + tail + ".";
            case PROHIBITION -> who + " must never " + verb + obj + tail + ".";
            case OBLIGATION -> "After every " + norm.triggeredBy() + " action, " + who + " must " + verb
                    + " within " + norm.deadlineMinutes() + " minutes.";
        };
        String meta = " [" + norm.strength().label.toLowerCase(Locale.ROOT) + "; on breach: "
                + norm.remedy().label.toLowerCase(Locale.ROOT);
        meta += norm.implementsLaw() != null ? "; implements " + norm.implementsLaw() + "]" : "]";
        return norm.id() + ": " + s + meta;
    }
}

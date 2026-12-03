package acgov;

import org.apache.jena.rdf.model.Model;
import org.apache.jena.rdf.model.ModelFactory;
import org.apache.jena.rdf.model.Property;
import org.apache.jena.rdf.model.RDFNode;
import org.apache.jena.rdf.model.Statement;
import org.apache.jena.rdf.model.StmtIterator;

import java.io.IOException;
import java.io.InputStream;
import java.io.StringReader;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

/**
 * Ontology access: the action/resource thesaurus (CRM E55 Types linked by P127).
 *
 * <p>Subsumption is precomputed once at load time, so the run-time monitor only does set
 * lookups (Section 4.1: heavy reasoning at design time, compiled at run time).
 */
public final class Ontology {
    public static final String ACO = "https://example.org/aco#";
    public static final String CRM = "http://www.cidoc-crm.org/cidoc-crm/";
    public static final String CRMDIG = "http://www.cidoc-crm.org/extensions/crmdig/";
    public static final String CRMINF = "http://www.cidoc-crm.org/extensions/crminf/";
    public static final String ACME = "https://example.org/acme#";
    public static final String RDF_TYPE = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type";

    private final Model graph;
    private final Map<String, Set<String>> ancestors = new HashMap<>();

    public Ontology() { this(resourceText("ontology/aco.ttl")); }

    public Ontology(String turtle) {
        graph = parseTurtle(turtle);
        Map<String, Set<String>> broader = new HashMap<>();
        Property p127 = graph.createProperty(CRM + "P127_has_broader_term");
        StmtIterator it = graph.listStatements(null, p127, (RDFNode) null);
        while (it.hasNext()) {
            Statement s = it.next();
            broader.computeIfAbsent(local(s.getSubject().getURI()), k -> new HashSet<>())
                   .add(local(s.getObject().asResource().getURI()));
        }
        Set<String> terms = new HashSet<>(broader.keySet());
        broader.values().forEach(terms::addAll);
        for (String t : terms) ancestors.put(t, Set.copyOf(closure(t, broader)));
    }

    private static Set<String> closure(String term, Map<String, Set<String>> broader) {
        Set<String> seen = new HashSet<>(Set.of(term));
        Deque<String> stack = new ArrayDeque<>(seen);
        while (!stack.isEmpty()) {
            for (String b : broader.getOrDefault(stack.pop(), Set.of())) {
                if (seen.add(b)) stack.push(b);
            }
        }
        return seen;
    }

    /** True if {@code term} equals {@code ancestor} or has it as a (transitive) broader term. */
    public boolean isA(String term, String ancestor) {
        Set<String> a = ancestors.get(term);
        return a == null ? term.equals(ancestor) : a.contains(ancestor);
    }

    public boolean known(String term) { return ancestors.containsKey(term); }

    public Model graph() { return graph; }

    // ------------------------------------------------------------------ helpers

    /** Local name of a URI: the part after '#', or after the last '/'. */
    public static String local(String uri) {
        int h = uri.lastIndexOf('#');
        return h >= 0 ? uri.substring(h + 1) : uri.substring(uri.lastIndexOf('/') + 1);
    }

    /** Parse Turtle; syntax errors become IllegalArgumentException (fail-safe rejection). */
    public static Model parseTurtle(String turtle) {
        Model m = ModelFactory.createDefaultModel();
        try {
            m.read(new StringReader(turtle), null, "TURTLE");
        } catch (RuntimeException e) {
            throw new IllegalArgumentException("Turtle syntax error: " + e.getMessage(), e);
        }
        return m;
    }

    /** Text of a classpath resource (the ontology and contracts are packaged with the jar). */
    public static String resourceText(String path) {
        try (InputStream in = Ontology.class.getClassLoader().getResourceAsStream(path)) {
            if (in == null) throw new IllegalStateException("missing resource " + path);
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}

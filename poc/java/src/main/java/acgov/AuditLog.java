package acgov;

import org.apache.jena.rdf.model.Model;
import org.apache.jena.rdf.model.ModelFactory;
import org.apache.jena.rdf.model.Property;
import org.apache.jena.rdf.model.RDFNode;
import org.apache.jena.rdf.model.Resource;
import org.apache.jena.rdf.model.ResourceFactory;
import org.apache.jena.vocabulary.RDF;

import java.io.StringWriter;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import static acgov.Ontology.ACME;
import static acgov.Ontology.ACO;
import static acgov.Ontology.CRM;
import static acgov.Ontology.CRMDIG;
import static acgov.Ontology.CRMINF;

/**
 * Tamper-evident audit plane (Section 7) with a CIDOC CRM export (Section 4.6).
 *
 * <p>Each entry is hash-chained to its predecessor. The export maps entries to CRM, CRMdig
 * and CRMinf statements: agent runs are D10 Software Executions carried out by the
 * accountable principal (never by the agent), decisions are E13 Attribute Assignments and
 * I5 Inference Makings, the agent's justification is an I4 Proposition Set.
 */
public final class AuditLog {
    public static final String GENESIS = "0".repeat(64);

    /** Result of verifying the chain: ok, or the index of the first bad entry. */
    public record Check(boolean ok, Integer firstBad) {}

    private AuditLog() {}

    private static String hash(Map<String, Object> body) { return Crypto.sha256Hex(Json.write(body)); }

    public static LogEntry append(Dynamic dyn, String kind, Map<String, Object> data) {
        String prev = dyn.log.isEmpty() ? GENESIS : dyn.log.get(dyn.log.size() - 1).hash;
        int i = dyn.log.size();
        Map<String, Object> body = Json.obj("i", i, "kind", kind, "t", dyn.state.clock, "data", data, "prev", prev);
        LogEntry e = new LogEntry(i, kind, dyn.state.clock, data, prev, hash(body));
        dyn.log.add(e);
        return e;
    }

    /** Recompute the chain. */
    public static Check verify(List<LogEntry> log) {
        String prev = GENESIS;
        for (LogEntry e : log) {
            if (!e.prev.equals(prev) || !hash(e.body()).equals(e.hash)) return new Check(false, e.i);
            prev = e.hash;
        }
        return new Check(true, null);
    }

    // ------------------------------------------------------------------ CIDOC CRM export
    private static Resource acme(String local) { return ResourceFactory.createResource(ACME + local); }
    private static Resource aco(String local) { return ResourceFactory.createResource(ACO + local); }
    private static Property crm(String local) { return ResourceFactory.createProperty(CRM + local); }
    private static Resource crmC(String local) { return ResourceFactory.createResource(CRM + local); }
    private static Property dig(String local) { return ResourceFactory.createProperty(CRMDIG + local); }
    private static Resource digC(String local) { return ResourceFactory.createResource(CRMDIG + local); }
    private static Property inf(String local) { return ResourceFactory.createProperty(CRMINF + local); }
    private static Resource infC(String local) { return ResourceFactory.createResource(CRMINF + local); }

    private static void add(Model g, Resource s, Property p, RDFNode o) { g.add(s, p, o); }

    public static Model toCrm(List<LogEntry> log, Map<String, String> principalOf) {
        return toCrm(log, principalOf, "Acme-Governance-Operations");
    }

    public static Model toCrm(List<LogEntry> log, Map<String, String> principalOf, String operator) {
        Model g = ModelFactory.createDefaultModel();
        g.setNsPrefix("crm", CRM).setNsPrefix("crmdig", CRMDIG).setNsPrefix("crminf", CRMINF)
         .setNsPrefix("aco", ACO).setNsPrefix("", ACME)
         .setNsPrefix("rdf", RDF.getURI());
        for (LogEntry e : log) {
            int i = e.i;
            Map<String, Object> d = e.data;
            Resource ts = acme("ts-" + i);
            add(g, ts, RDF.type, crmC("E52_Time-Span"));
            add(g, ts, crm("P82_at_some_time_within"), g.createLiteral("minute " + e.t));
            switch (e.kind) {
                case "proposal" -> {
                    Resource run = acme("run-" + i), prop = acme("proposal-" + i);
                    add(g, run, RDF.type, digC("D10_Software_Execution"));
                    add(g, run, crm("P14_carried_out_by"),
                            acme(principalOf.getOrDefault((String) d.get("agent"), "Unknown")));
                    add(g, run, dig("L23_used_software_or_firmware"), acme((String) d.get("agent")));
                    add(g, run, dig("L11_had_output"), prop);
                    add(g, run, crm("P4_has_time-span"), ts);
                    add(g, prop, RDF.type, crmC("E73_Information_Object"));
                    add(g, prop, crm("P3_has_note"), g.createLiteral((String) d.get("raw")));
                    if (d.get("action_type") != null) {
                        add(g, prop, crm("P2_has_type"), aco((String) d.get("action_type")));
                    }
                }
                case "decision" -> {
                    Resource dec = acme("decision-" + i);
                    add(g, dec, RDF.type, crmC("E13_Attribute_Assignment"));
                    add(g, dec, RDF.type, infC("I5_Inference_Making"));
                    add(g, dec, crm("P14_carried_out_by"), acme(operator));
                    add(g, dec, crm("P140_assigned_attribute_to"), acme("proposal-" + d.get("proposal_entry")));
                    add(g, dec, crm("P177_assigned_property_of_type"), aco("verdict"));
                    add(g, dec, crm("P141_assigned"), aco((String) d.get("verdict")));
                    add(g, dec, crm("P4_has_time-span"), ts);
                    for (Object nid : (List<?>) d.get("justified_by")) {
                        add(g, dec, inf("J1_used_as_premise"),
                                acme("belief-in-force-" + ((String) nid).replace(':', '-')));
                    }
                    add(g, dec, crm("P3_has_note"), g.createLiteral((String) d.get("reason")));
                    Object used = d.get("overrides");
                    if (used instanceof List<?> ids) {
                        for (Object oid : ids) {                         // the human exception it rests on
                            add(g, acme((String) oid), RDF.type, aco("Override"));
                            add(g, dec, crm("P17_was_motivated_by"), acme((String) oid));
                        }
                    }
                }
                case "approval_request" -> {
                    Resource req = acme((String) d.get("request")), just = acme("justification-" + i);
                    add(g, req, RDF.type, crmC("E73_Information_Object"));
                    add(g, req, RDF.type, aco("ApprovalRequest"));
                    add(g, req, crm("P3_has_note"), g.createLiteral((String) d.get("rendering")));
                    add(g, just, RDF.type, infC("I4_Proposition_Set"));       // asserted, NOT believed
                    add(g, just, crm("P3_has_note"),
                            g.createLiteral("UNTRUSTED: " + d.get("untrusted_justification")));
                    add(g, req, crm("P67_refers_to"), just);
                }
                case "approval" -> {
                    Resource ap = acme("approval-" + i);
                    add(g, ap, RDF.type, crmC("E13_Attribute_Assignment"));
                    add(g, ap, crm("P14_carried_out_by"), acme((String) d.get("approver")));
                    add(g, ap, crm("P140_assigned_attribute_to"), acme((String) d.get("override")));
                    add(g, acme((String) d.get("override")), RDF.type, aco("Override"));
                    add(g, acme((String) d.get("override")), crm("P67_refers_to"), acme((String) d.get("request")));
                    add(g, ap, crm("P141_assigned"), aco("Allow"));
                    add(g, ap, crm("P4_has_time-span"), ts);
                }
                case "effect" -> {
                    Resource ex = acme((String) d.get("effect"));
                    add(g, ex, RDF.type, digC("D10_Software_Execution"));
                    add(g, ex, crm("P14_carried_out_by"),
                            acme(principalOf.getOrDefault((String) d.get("agent"), "Unknown")));
                    add(g, ex, dig("L10_had_input"), acme("proposal-" + d.get("proposal_entry")));
                    add(g, ex, crm("P2_has_type"), aco((String) d.get("action_type")));
                    add(g, ex, crm("P17_was_motivated_by"), acme("decision-" + d.get("decision_entry")));
                    add(g, ex, crm("P4_has_time-span"), ts);
                }
                case "alert", "violation", "suspension" -> {
                    Resource ev = acme(e.kind + "-" + i);
                    add(g, ev, RDF.type, crmC("E13_Attribute_Assignment"));
                    add(g, ev, crm("P2_has_type"),
                            aco(e.kind.substring(0, 1).toUpperCase(Locale.ROOT) + e.kind.substring(1)));
                    add(g, ev, crm("P3_has_note"), g.createLiteral(Json.write(d)));
                    add(g, ev, crm("P4_has_time-span"), ts);
                }
                default -> { }
            }
        }
        return g;
    }

    public static String toTurtle(Model g) {
        StringWriter w = new StringWriter();
        g.write(w, "TURTLE");
        return w.toString();
    }
}

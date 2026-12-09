package acgov;

import org.apache.jena.rdf.model.Model;
import org.apache.jena.rdf.model.Resource;
import org.apache.jena.vocabulary.OWL;
import org.apache.jena.vocabulary.RDF;
import org.apache.jena.vocabulary.RDFS;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.*;

/** Tests for the Agent Contract Ontology and its SHACL shapes (Python: tests/test_ontology.py). */
class OntologyTest {
    static final Model G = Ontology.parseTurtle(Ontology.resourceText("ontology/aco.ttl"));

    static Resource aco(String t) { return G.createResource(Ontology.ACO + t); }

    @Test
    void everyClassAndRelationOfThePaperIsDeclared() {
        String classes = "Principal Agent Role GovernanceUnit ActionType Proposal Tool Capability DataClass Contract Norm "
                + "Condition Deadline Remedy NormStrength Delegation Override ApprovalRequest Quorum Revocation Decision "
                + "Violation LogEntry Signature RiskLevel Reversibility LegalSource Human Organization TaskAgent "
                + "OrchestratorAgent RootContract DelegatedContract TaskMandate Permission Prohibition Obligation "
                + "Threshold RateLimit TimeWindow Membership DataFlowRule";
        for (String c : classes.split(" ")) assertTrue(G.contains(aco(c), RDF.type, OWL.Class), c);
        String rels = "boundTo issuedBy refines scope designatedContract hasNorm concerns onResource hasCondition "
                + "hasDeadline triggeredBy hasRemedy hasStrength implements actsFor memberOf playsRole spawnedBy holds "
                + "authorizes proposedBy instanceOf decides justifiedBy exempts approvedBy signedBy delegatedBy "
                + "delegatedTo delegatedContract";
        for (String r : rels.split(" ")) {
            assertTrue(G.contains(aco(r), RDF.type, OWL.ObjectProperty)
                    || G.contains(aco(r), RDF.type, OWL.DatatypeProperty), r);
        }
    }

    @Test
    void everyTermHasALabelAndAScopeNote() {
        List<String> missing = new ArrayList<>();
        G.listSubjectsWithProperty(RDF.type).forEachRemaining(s -> {
            if (s.isURIResource() && s.getURI().startsWith(Ontology.ACO)
                    && (!s.hasProperty(RDFS.label) || !s.hasProperty(RDFS.comment))) missing.add(s.getURI());
        });
        assertEquals(List.of(), missing);
    }

    @Test
    void anAgentIsNeverACrmActor() {
        Resource agent = aco("Agent");
        assertTrue(agent.hasProperty(RDFS.subClassOf, G.createResource(Ontology.CRMDIG + "D14_Software")));
        for (String e : List.of("E39_Actor", "E21_Person", "E74_Group")) {
            assertFalse(agent.hasProperty(RDFS.subClassOf, G.createResource(Ontology.CRM + e)), e);
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"c_l0_constitution.ttl", "c_l2_purchasing.ttl", "c_l4_proc17.ttl", "c_dataowner.ttl"})
    void scenarioContractsConformToTheShapes(String name) {
        Shapes.Result r = Shapes.validateContract(Scenario.contractText(name));
        assertTrue(r.conforms(), r.messages().toString());
    }

    static final String PROC17 = Scenario.contractText("c_l4_proc17.ttl");

    static Stream<org.junit.jupiter.params.provider.Arguments> broken() {
        Object[] kv = {
                "obligation without deadline", new String[]{"aco:hasDeadline \"PT1H\" ;", "", "deadline"},
                "unknown action type", new String[]{"aco:concerns aco:Read", "aco:concerns aco:Teleport", "action type"},
                "no issuer", new String[]{"aco:issuedBy :Head-of-Purchasing ;", "", "issuer"},
                "no parent", new String[]{"aco:refines  :C-Purchasing ;", "", "refine a parent"},
                "rate limit without maximum", new String[]{"aco:max \"5000\"^^xsd:decimal ;", "", "maximum"},
                "inviolable but escalated", new String[]{"aco:hasRemedy aco:Block ; aco:hasStrength aco:Inviolable",
                        "aco:hasRemedy aco:Escalate ; aco:hasStrength aco:Inviolable", "cannot be escalated"},
                "rate limit aggregated with aco:scope", new String[]{"aco:aggregatedOver aco:PerAgent",
                        "aco:scope aco:PerAgent", "aggregatedOver"},
                "two permitted regions", new String[]{"aco:permittedRegion :EU", "aco:permittedRegion :EU , :US",
                        "permitted region"},
                "unknown place", new String[]{"aco:permittedRegion :EU", "aco:permittedRegion :Atlantis", "known place"},
                "data-flow rule without attribute", new String[]{"aco:attribute aco:destinationRegion ;", "",
                        "destination region"},
                "unknown issuer", new String[]{"aco:issuedBy :Head-of-Purchasing", "aco:issuedBy :Somebody",
                        "known principal"},
                "bound to a human", new String[]{"aco:boundTo  :ProcurementBot-17", "aco:boundTo  :Head-of-Purchasing",
                        "binds agents or roles"}};
        Map<String, String[]> m = new java.util.LinkedHashMap<>();
        for (int i = 0; i < kv.length; i += 2) m.put((String) kv[i], (String[]) kv[i + 1]);
        return m.values().stream().map(a -> org.junit.jupiter.params.provider.Arguments.of((Object) a));
    }

    @Test
    void noIriIsBothAClassAndAVocabularyTerm() {
        Resource e55 = G.createResource(Ontology.CRM + "E55_Type");
        G.listSubjectsWithProperty(RDF.type, OWL.Class).forEachRemaining(c ->
                assertFalse(c.hasProperty(RDF.type, e55), c.toString()));
        assertTrue(aco("ToolResource").hasProperty(G.createProperty(Ontology.CRM + "P127_has_broader_term"), aco("Resource")));
    }

    @Test
    void contractScopeAndRateLimitAggregationAreSeparateRelations() {
        assertTrue(aco("scope").hasProperty(RDFS.domain, aco("Contract")));
        assertTrue(aco("scope").hasProperty(RDFS.range, aco("ActionType")));
        assertTrue(aco("aggregatedOver").hasProperty(RDFS.domain, aco("RateLimit")));
        assertTrue(aco("aggregatedOver").hasProperty(RDFS.range, aco("LimitScope")));
    }

    @Test
    void riskQuorumsAreKOfNQuorums() {
        Map<String, Integer> k = Map.of("Low", 1, "Medium", 1, "High", 2, "Critical", 3);
        k.forEach((risk, size) -> {
            Resource q = aco(risk).getPropertyResourceValue(G.createProperty(Ontology.ACO + "defaultQuorum"));
            assertEquals(size, q.getProperty(G.createProperty(Ontology.ACO + "quorumSize")).getInt(), risk);
        });
    }

    @ParameterizedTest
    @ValueSource(ints = {2, 3, 4})
    void shapesCheckKOfNQuorums(int k) {
        String q = "@prefix aco: <" + Ontology.ACO + "> .\n@prefix : <" + Ontology.ACME + "> .\n"
                + ":Q a aco:Quorum ; aco:quorumSize " + k + " ; aco:eligibleApprovers :PaymentsCommittee .\n"
                + ":PaymentsCommittee aco:member :Alice , :Bob , :Carol .\n"
                + ":Alice a aco:Human . :Bob a aco:Human . :Carol a aco:Human .\n";
        Shapes.Result r = Shapes.validateContract(q);
        assertEquals(k <= 3, r.conforms(), r.messages().toString());
    }

    @ParameterizedTest
    @ValueSource(strings = {":Acme a aco:Organization", ":ProcurementBot-17 a aco:TaskAgent", ":Mallory a aco:Role"})
    void shapesCountOnlyHumanApprovers(String intruder) {
        String name = intruder.substring(0, intruder.indexOf(' '));
        String q = "@prefix aco: <" + Ontology.ACO + "> .\n@prefix : <" + Ontology.ACME + "> .\n"
                + ":Q a aco:Quorum ; aco:quorumSize 2 ; aco:eligibleApprovers :G .\n"
                + ":G aco:member :Alice , :Bob , " + name + " .\n"
                + ":Alice a aco:Human . :Bob a aco:Human . " + intruder + " .\n";
        Shapes.Result r = Shapes.validateContract(q);
        assertFalse(r.conforms());
        assertTrue(r.messages().stream().anyMatch(m -> m.contains("must be a human")), r.messages().toString());
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "aco:actionHash", "aco:expiresAt", "aco:exempts"})
    void shapesCheckOverrideStructure(String drop) {
        String o = ":O1 a aco:Override ; aco:approvedBy :Alice ; aco:exempts :N1 ;\n"
                + "  aco:actionHash \"9f2c\" ; aco:expiresAt \"2026-12-09T12:00:00\"^^xsd:dateTime ; aco:maxUses 1 .\n";
        if (!drop.isEmpty()) o = o.replaceAll(drop + " [^;]+;", "");
        String q = "@prefix aco: <" + Ontology.ACO + "> .\n@prefix : <" + Ontology.ACME + "> .\n"
                + "@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .\n"
                + ":Alice a aco:Human .\n:N1 a aco:Permission ; aco:concerns aco:Transfer ; aco:onResource aco:Money .\n" + o;
        Shapes.Result r = Shapes.validateContract(q);
        assertEquals(drop.isEmpty(), r.conforms(), drop + " " + r.messages());
    }

    @Test
    void directoryPlacesAndLabels() {
        Ontology ont = new Ontology();
        assertTrue(ont.within("France", "EU") && ont.within("EU", "EU"));
        assertFalse(ont.within("US", "EU") || ont.within("UNKNOWN", "EU"));
        assertEquals(new Directories().labels, ont.dataLabels());
    }

    @ParameterizedTest
    @MethodSource("broken")
    void shapesRejectMalformedContracts(String[] c) {
        String text = PROC17.replace(c[0], c[1]);
        assertNotEquals(PROC17, text, "mutation did not apply");
        Shapes.Result r = Shapes.validateContract(text);
        assertFalse(r.conforms());
        assertTrue(r.messages().stream().anyMatch(s -> s.contains(c[2])), r.messages().toString());
    }

    @Test
    void odrlMappingIsAsDocumented() {
        String skos = "http://www.w3.org/2004/02/skos/core#", odrl = "http://www.w3.org/ns/odrl/2/";
        java.util.Set<String> expected = java.util.Set.of(
                "Contract closeMatch Policy", "Norm closeMatch Rule", "Permission closeMatch Permission",
                "Prohibition closeMatch Prohibition", "Obligation closeMatch Duty", "Principal closeMatch Party",
                "ActionType closeMatch Action", "Condition closeMatch Constraint", "issuedBy closeMatch assigner",
                "boundTo closeMatch assignee", "concerns closeMatch action", "onResource closeMatch target",
                "hasCondition closeMatch constraint", "hasRemedy relatedMatch remedy", "refines relatedMatch inheritFrom");
        java.util.Set<String> found = new java.util.HashSet<>();
        for (String rel : List.of("closeMatch", "relatedMatch")) {
            G.listStatements(null, G.createProperty(skos + rel), (org.apache.jena.rdf.model.RDFNode) null).forEachRemaining(st -> {
                String sub = st.getSubject().getURI(), obj = st.getObject().asResource().getURI();
                assertTrue(sub.startsWith(Ontology.ACO) && obj.startsWith(odrl), sub + " " + obj);
                found.add(sub.substring(Ontology.ACO.length()) + " " + rel + " " + obj.substring(odrl.length()));
            });
            assertTrue(G.contains(G.createResource(skos + rel), RDF.type, OWL.AnnotationProperty));
        }
        assertEquals(expected, found);
    }
}

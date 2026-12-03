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
        Map<String, String[]> m = Map.of(
                "obligation without deadline", new String[]{"aco:hasDeadline \"PT1H\" ;", "", "deadline"},
                "unknown action type", new String[]{"aco:concerns aco:Read", "aco:concerns aco:Teleport", "action type"},
                "no issuer", new String[]{"aco:issuedBy :Head-of-Purchasing ;", "", "issuer"},
                "no parent", new String[]{"aco:refines  :C-Purchasing ;", "", "refine a parent"},
                "rate limit without maximum", new String[]{"aco:max \"5000\"^^xsd:decimal ;", "", "maximum"},
                "inviolable but escalated", new String[]{"aco:hasRemedy aco:Block ; aco:hasStrength aco:Inviolable",
                        "aco:hasRemedy aco:Escalate ; aco:hasStrength aco:Inviolable", "cannot be escalated"});
        return m.values().stream().map(a -> org.junit.jupiter.params.provider.Arguments.of((Object) a));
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
}

package acgov;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

/** The demo app: the shared scenario scripts give the expected outcomes (as in Python, tests/test_demoapp.py). */
class DemoAppTest {

    @Test
    @SuppressWarnings("unchecked")
    void everyScenarioStepHasItsExpectedOutcome() {
        List<Map<String, Object>> index = DemoSession.scenarioIndex();
        assertTrue(index.size() >= 6);
        for (Map<String, Object> sc : index) {
            DemoSession s = new DemoSession(sc);
            s.runAll();
            List<Object> steps = (List<Object>) sc.get("steps");
            assertEquals(steps.size(), s.history.size());
            for (Map<String, Object> r : s.history) {
                assertNotEquals(Boolean.FALSE, r.get("ok"),
                        sc.get("id") + " step " + r.get("index") + ": expected " + r.get("expect") + ", got " + r.get("outcome"));
                if (r.get("do").equals("propose") || r.get("do").equals("retry")) {
                    assertTrue(r.get("expect") != null, "proposal steps state their expected verdict");
                }
            }
            assertEquals(Boolean.TRUE, ((Map<String, Object>) s.snapshot().get("log")).get("valid"));
        }
    }

    @Test
    @SuppressWarnings("unchecked")
    void traceShowsHowEachContractJudged() {
        DemoSession s = new DemoSession(DemoSession.loadScenario("worked-example"));
        s.step();
        s.step();                                                   // 4,800 EUR: escalated by N1
        List<Map<String, Object>> trace = (List<Map<String, Object>>) s.history.get(1).get("trace");
        Map<String, Object> proc = trace.stream().filter(r -> r.get("contract").equals("C-Proc-17")).findFirst().orElseThrow();
        assertEquals("blocks", proc.get("outcome"));
        assertNull(proc.get("covered_by"));
        assertEquals(List.of("N1"), proc.get("permissions"));
        Map<String, Object> dataOwner = trace.stream().filter(r -> r.get("contract").equals("C-DataOwner")).findFirst().orElseThrow();
        assertFalse((Boolean) dataOwner.get("judges"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void apiRoutesFreePlay() {
        DemoApp app = new DemoApp("free");
        Map<String, Object> st = app.handle("POST", "/api/propose",
                Json.obj("raw", "{\"tool\":\"bank.transfer\",\"args\":{\"amount\":9000,\"iban\":\"DE89SOUTH001\"}}"));
        List<Map<String, Object>> reqs = (List<Map<String, Object>>) st.get("requests");
        assertEquals(1, reqs.size());
        st = app.handle("POST", "/api/approve", Json.obj("request", reqs.get(0).get("id"), "approver", "Head-of-Purchasing"));
        st = app.handle("POST", "/api/propose",
                Json.obj("raw", "{\"tool\":\"bank.transfer\",\"args\":{\"amount\":9000,\"iban\":\"DE89SOUTH001\"}}"));
        List<Map<String, Object>> h = (List<Map<String, Object>>) st.get("history");
        assertEquals("Allow", h.get(h.size() - 1).get("outcome"));
        st = app.handle("POST", "/api/reset", Json.obj("scenario", "sub-agents"));
        assertEquals("sub-agents", ((Map<String, Object>) st.get("scenario")).get("id"));
        assertEquals("Java", st.get("engine"));
    }

    // ---------------------------------------------------------------- audit as data (SPARQL)
    @SuppressWarnings("unchecked")
    private static List<List<String>> rows(DemoSession s, String id) {
        String q = (String) DemoSession.queryIndex().stream().filter(x -> x.get("id").equals(id))
                .findFirst().orElseThrow().get("query");
        return (List<List<String>>) s.sparql(q).get("rows");
    }

    @Test
    void auditQueriesAnswerWhoAllowedWhat() {
        DemoSession s = new DemoSession(DemoSession.loadScenario("worked-example"));
        s.runAll();
        List<List<String>> why = rows(s, "why-effects");
        assertEquals(4, why.size());
        // exactly one payment rests on a human override, signed by the Head of Purchasing
        assertEquals(1, why.stream().filter(r -> r.get(4).equals("Head-of-Purchasing")).count());
        assertTrue(why.stream().allMatch(r -> r.get(2).endsWith("#Acme")), "effects are never acts of the agent");
        List<List<String>> stopped = rows(s, "stopped-by-norm");
        assertTrue(stopped.stream().anyMatch(r -> r.get(1).equals("N2") && r.get(0).endsWith("#Deny")));
        assertEquals(2, rows(s, "human-approvals").size());
        assertEquals(5, rows(s, "denied-attempts").size());
        assertEquals(1, rows(s, "governance-alerts").size());
    }

    @Test
    void sparqlIsReadOnlyAndLocal() {
        DemoSession s = new DemoSession(DemoSession.loadScenario("worked-example"));
        assertThrows(IllegalArgumentException.class,
                () -> s.sparql("SELECT * WHERE { SERVICE <http://example.org/sparql> { ?s ?p ?o } }"));
        assertThrows(IllegalArgumentException.class, () -> s.sparql("CLEAR ALL"));
        assertThrows(RuntimeException.class, () -> s.sparql("DELETE WHERE { ?s ?p ?o } # SELECT"));
    }
}

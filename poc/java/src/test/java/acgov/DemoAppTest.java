package acgov;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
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
}

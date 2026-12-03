package acgov;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * All mutable parts of the system: state, overrides, requests, world, log. Everything
 * mutable lives here, so the bounded model checker can snapshot and restore it cheaply.
 */
public final class Dynamic {
    public WrapperState state = new WrapperState();
    public final Map<String, OverrideRecord> overrides = new LinkedHashMap<>();
    public final Map<String, ApprovalRequest> requests = new LinkedHashMap<>();
    public final List<Effect> world = new ArrayList<>();     // effects actually performed (executor)
    public final List<LogEntry> log = new ArrayList<>();     // hash-chained audit entries
    public int counter = 0;

    public String nextId(String prefix) {
        counter += 1;
        return prefix + "-" + counter;
    }

    public Dynamic snapshot() {
        Dynamic d = new Dynamic();
        d.state = state.copy();
        overrides.forEach((k, o) -> d.overrides.put(k, o.copy()));
        d.requests.putAll(requests);          // requests are never mutated
        d.world.addAll(world);                // effect records are immutable
        d.log.addAll(log);                    // log entries are never mutated by the system
        d.counter = counter;
        return d;
    }
}

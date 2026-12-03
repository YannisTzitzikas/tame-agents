package acgov;

import java.util.Collections;
import java.util.Map;
import java.util.Objects;
import java.util.SortedMap;
import java.util.TreeMap;

/**
 * A typed, ontology-level description of an effect (Principle 4).
 *
 * <p>Built ONLY by a trusted tool adapter from a concrete tool call, never by the LLM.
 * Immutable; its hash binds approvals and decisions to this exact action.
 */
public final class ActionTerm {
    private final String agent;
    private final String actionType;
    private final String resourceType;
    private final SortedMap<String, Object> attributes;
    private final String tool;
    private final SortedMap<String, String> call;     // the concrete call the executor will run
    private final String hash;

    public ActionTerm(String agent, String actionType, String resourceType,
                      Map<String, Object> attributes, String tool, Map<String, String> call) {
        this.agent = agent;
        this.actionType = actionType;
        this.resourceType = resourceType;
        this.attributes = Collections.unmodifiableSortedMap(new TreeMap<>(attributes));
        this.tool = tool;
        this.call = Collections.unmodifiableSortedMap(new TreeMap<>(call));
        this.hash = Crypto.sha256Hex(canonical());
    }

    public ActionTerm withTool(String newTool) {
        return new ActionTerm(agent, actionType, resourceType, attributes, newTool, call);
    }

    public String agent() { return agent; }
    public String actionType() { return actionType; }
    public String resourceType() { return resourceType; }
    public SortedMap<String, Object> attributes() { return attributes; }
    public String tool() { return tool; }
    public SortedMap<String, String> call() { return call; }
    public String hash() { return hash; }

    public Object attr(String key) { return attributes.get(key); }

    public Object attr(String key, Object dflt) { return attributes.getOrDefault(key, dflt); }

    /** Numeric attribute, or null if absent or not a number. */
    public Double num(String key) {
        return attributes.get(key) instanceof Number n ? n.doubleValue() : null;
    }

    public String canonical() {
        return Json.write(Json.obj("agent", agent, "type", actionType, "resource", resourceType,
                "attributes", attributes, "tool", tool, "call", call));
    }

    @Override
    public boolean equals(Object o) {
        return o instanceof ActionTerm t && t.hash.equals(hash);
    }

    @Override
    public int hashCode() { return Objects.hash(hash); }

    @Override
    public String toString() {
        return actionType + "(" + resourceType + ", " + attributes + ") by " + agent;
    }
}

package acgov;

import java.util.List;
import java.util.SortedMap;

/** An effect the executor actually performed on the world. Immutable. */
public record Effect(String id, String agent, String actionType, String resourceType, String actionHash,
                     SortedMap<String, Object> attributes, List<String> overrides, int day,
                     String decisionTag) {
    public Effect {
        overrides = List.copyOf(overrides);
    }
}

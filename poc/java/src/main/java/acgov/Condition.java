package acgov;

import java.util.Set;

/**
 * A predicate limiting when a norm applies.
 *
 * @param kind      RateLimit, Threshold, Membership or DataFlowRule
 * @param attribute e.g. "amount", "payee"
 * @param max       RateLimit / Threshold
 * @param window    RateLimit, e.g. "P1D"
 * @param scope     RateLimit: "PerAgent" or "Unit"
 * @param members   Membership
 * @param region    DataFlowRule: destinationOutside region
 */
public record Condition(String kind, String attribute, Double max, String window, String scope,
                        Set<String> members, String region) {
    public Condition {
        members = Set.copyOf(members);
        if (scope == null) scope = "PerAgent";
    }
}

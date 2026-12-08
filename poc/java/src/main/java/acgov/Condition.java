package acgov;

import java.util.Set;

/**
 * A predicate limiting when a norm applies.
 *
 * @param kind      RateLimit, Threshold, Membership or DataFlowRule
 * @param attribute e.g. "amount", "payee"
 * @param max       RateLimit / Threshold
 * @param window    RateLimit, e.g. "P1D"
 * @param aggregatedOver RateLimit (aco:aggregatedOver): "PerAgent" or "Unit"
 * @param members   Membership
 * @param region    DataFlowRule: aco:permittedRegion
 */
public record Condition(String kind, String attribute, Double max, String window, String aggregatedOver,
                        Set<String> members, String region) {
    public Condition {
        members = Set.copyOf(members);
        if (aggregatedOver == null) aggregatedOver = "PerAgent";
    }
}

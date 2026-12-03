package acgov;

import java.security.PublicKey;
import java.util.Set;

/**
 * A party that holds rights and can be held accountable.
 *
 * @param kind  "human", "organization" or "agent"
 * @param level place in the hierarchy (0 = top)
 * @param roles e.g. ContractAuthority, OverrideAuthority, Operator
 */
public record Principal(String id, String kind, int level, Set<String> roles, PublicKey publicKey) {
    public Principal {
        roles = Set.copyOf(roles);
    }
}

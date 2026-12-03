package acgov;

import java.util.List;
import java.util.Set;

/**
 * A compiled contract. The monitor never reasons over RDF at run time: contracts are
 * compiled from Turtle into these immutable records once, at load time.
 *
 * @param level      0 = constitution (top)
 * @param refines    parent contract id, or null for a root contract
 * @param scope      action types this contract judges
 * @param sourceText canonical Turtle, which is what gets signed
 */
public record Contract(String id, int level, String issuedBy, List<Norm> norms, String refines,
                       Set<String> boundTo, String scope, String kind, String sourceText) {
    public Contract {
        norms = List.copyOf(norms);
        boundTo = Set.copyOf(boundTo);
    }

    public Norm norm(String normId) {
        for (Norm n : norms) if (n.id().equals(normId)) return n;
        return null;
    }
}

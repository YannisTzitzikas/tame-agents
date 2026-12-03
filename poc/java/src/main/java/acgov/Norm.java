package acgov;

import java.util.List;

/**
 * A single clause of a contract.
 *
 * @param concerns        action type (a CRM E55 Type), e.g. "Transfer"
 * @param onResource      resource type, e.g. "Money"
 * @param implementsLaw   LegalSource (legal provenance), or null
 * @param triggeredBy     Obligation: action type that triggers it, or null
 * @param deadlineMinutes Obligation: deadline, or null
 */
public record Norm(String id, NormKind kind, String concerns, String onResource,
                   List<Condition> conditions, Remedy remedy, Strength strength,
                   String implementsLaw, String triggeredBy, Integer deadlineMinutes) {
    public Norm {
        conditions = List.copyOf(conditions);
    }
}

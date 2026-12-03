package acgov;

import java.util.List;

/**
 * Created by the WRAPPER (never the LLM) when only overridable norms block an action.
 *
 * @param rendering              natural-language rendering of the blocked clauses
 * @param untrustedJustification the agent's text, shown to approvers as UNTRUSTED
 * @param issuerLevel            level of the issuer of the blocked clause(s)
 */
public record ApprovalRequest(String id, ActionTerm action, List<String> blocking, Risk risk,
                              int quorum, String rendering, String untrustedJustification,
                              int issuerLevel, int createdAt) {
    public ApprovalRequest {
        blocking = List.copyOf(blocking);
    }
}

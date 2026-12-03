package acgov;

import java.util.ArrayList;
import java.util.List;

/**
 * ACO Override (named OverrideRecord to avoid clashing with java.lang.Override): a human-approved, scoped, expiring, single-use exemption from one or more norms.
 * Mutable (approvals are added, uses counted); the model checker copies it with {@link #copy()}.
 */
public final class OverrideRecord {
    /** One approver's signature over {@link #payload()}, hex-encoded. */
    public record Approval(String approver, String signatureHex) {}

    public final String id;
    public final List<String> normIds;
    public final String actionHash;
    public final int expiresAt;                 // logical minutes
    public final int maxUses;
    public final String nonce;
    public final List<Approval> approvals = new ArrayList<>();
    public int uses = 0;

    public OverrideRecord(String id, List<String> normIds, String actionHash, int expiresAt, int maxUses,
                    String nonce) {
        this.id = id;
        this.normIds = List.copyOf(normIds);
        this.actionHash = actionHash;
        this.expiresAt = expiresAt;
        this.maxUses = maxUses;
        this.nonce = nonce;
    }

    /** The exact bytes every approver signs: binds the override to one action hash. */
    public byte[] payload() {
        return Crypto.utf8(Json.write(Json.obj("id", id, "norms", normIds, "action", actionHash,
                "expires", expiresAt, "max_uses", maxUses, "nonce", nonce)));
    }

    public OverrideRecord copy() {
        OverrideRecord o = new OverrideRecord(id, normIds, actionHash, expiresAt, maxUses, nonce);
        o.approvals.addAll(approvals);
        o.uses = uses;
        return o;
    }
}

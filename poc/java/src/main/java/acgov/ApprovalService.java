package acgov;

import java.security.PrivateKey;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Human approval for contract bypass (Section 6 of the paper).
 * <ul>
 *   <li>The WRAPPER, not the LLM, creates the approval request.</li>
 *   <li>The agent's justification is carried as untrusted text (a CRMinf I4 Proposition Set).</li>
 *   <li>Approvers sign the exact action hash with Ed25519; quorum grows with risk.</li>
 *   <li>Overrides are single-use and expire; the monitor re-verifies everything at use time,
 *       so nothing here needs to be trusted for safety.</li>
 * </ul>
 */
public final class ApprovalService {
    public static final int DEFAULT_TTL_MINUTES = 240;

    private final ContractRegistry reg;
    private final TrustStore trust;

    public ApprovalService(ContractRegistry registry, TrustStore trust) {
        this.reg = registry;
        this.trust = trust;
    }

    public ApprovalRequest createRequest(ActionTerm term, Decision decision, String justification, Dynamic dyn) {
        Risk risk = Adapters.TOOLS.get(term.tool()).risk().apply(term);
        List<String> renderings = new ArrayList<>();
        List<Integer> levels = new ArrayList<>();
        for (String nid : decision.blocking()) {
            ContractRegistry.NormRef ref = reg.findNorm(nid);
            renderings.add(Contracts.render(ref.contract(), ref.norm()));
            levels.add(trust.get(ref.contract().issuedBy()).level());
        }
        ApprovalRequest req = new ApprovalRequest(dyn.nextId("request"), term, decision.blocking(), risk,
                risk.quorum, String.join("\n", renderings), justification,
                levels.isEmpty() ? 0 : Collections.min(levels), dyn.state.clock);
        dyn.requests.put(req.id(), req);
        return req;
    }

    /** The override text every approver signs; it binds the exact action hash. */
    public OverrideRecord draftOverride(ApprovalRequest req, Dynamic dyn) {
        String oid = "override-" + req.id();
        OverrideRecord existing = dyn.overrides.get(oid);
        if (existing != null) return existing;
        String nonce = Crypto.sha256Hex(req.id() + "|" + req.action().hash()).substring(0, 16);
        OverrideRecord o = new OverrideRecord(oid, req.blocking(), req.action().hash(),
                req.createdAt() + DEFAULT_TTL_MINUTES, 1, nonce);
        dyn.overrides.put(oid, o);
        return o;
    }

    /** Record one approver's signature. Whether it COUNTS is decided by the monitor (A4). */
    public OverrideRecord approve(ApprovalRequest req, String approverId, PrivateKey privateKey, Dynamic dyn) {
        OverrideRecord o = draftOverride(req, dyn);
        for (OverrideRecord.Approval a : o.approvals) if (a.approver().equals(approverId)) return o;
        o.approvals.add(new OverrideRecord.Approval(approverId, Crypto.signHex(privateKey, o.payload())));
        return o;
    }
}

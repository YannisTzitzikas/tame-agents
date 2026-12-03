package acgov;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The signed contract registry (governance plane, Section 7).
 *
 * <ul>
 *   <li>Every contract is signed by its issuer with Ed25519; the registry verifies the
 *       signature on every load, so an edited or forged contract is simply ignored.</li>
 *   <li>Issuers must hold authority for the level they write at (separation of powers).</li>
 *   <li>An agent may never author a contract that binds itself or modifies governance (A3).</li>
 * </ul>
 */
public final class ContractRegistry {
    /** A rejected submission, kept for audit. */
    public record Rejection(String reason, String excerpt) {}

    /** A contract together with the contract that holds a given norm. */
    public record NormRef(Contract contract, Norm norm) {}

    private static final class RegistryError extends Exception {
        RegistryError(String m) { super(m); }
    }

    private final TrustStore trust;
    private final Map<String, Contract> contracts = new LinkedHashMap<>();
    private final List<Rejection> rejected = new ArrayList<>();
    private final Map<String, String> designated = new HashMap<>();   // agent -> its own contract

    public ContractRegistry(TrustStore trust) { this.trust = trust; }

    public Map<String, Contract> contracts() { return contracts; }

    public List<Rejection> rejected() { return rejected; }

    /**
     * Operator-maintained manifest. If the designated contract is missing or invalid, NOTHING
     * is in force for the agent: other chains (e.g. a data-owner policy linked to the
     * constitution's broad permission) must never become a fallback grant.
     */
    public void designate(String agent, String contractId) { designated.put(agent, contractId); }

    /** Verify, authorize and register a signed contract. Returns null if rejected. */
    public Contract submit(String turtle, String issuerId, byte[] signature) {
        try {
            if (!trust.verify(issuerId, Crypto.utf8(turtle), signature)) {
                throw new RegistryError("signature invalid: contract forged or edited after signing");
            }
            Contract c = Contracts.compile(turtle);
            if (!c.issuedBy().equals(issuerId)) throw new RegistryError("declared issuer differs from signer");
            Principal issuer = trust.get(issuerId);
            if (issuer.kind().equals("agent")) {
                // A3: an agent may only issue task mandates for agents it spawned.
                throw new RegistryError("A3: agents cannot author contracts in this proof of concept");
            }
            if (!issuer.roles().contains("ContractAuthority") || issuer.level() > c.level()) {
                throw new RegistryError("issuer lacks authority at this level");
            }
            if (c.refines() != null) {
                Contract parent = contracts.get(c.refines());
                if (parent == null) throw new RegistryError("parent " + c.refines() + " not registered");
                if (parent.level() >= c.level()) {
                    throw new RegistryError("a delegated contract must sit below its parent");
                }
            }
            contracts.put(c.id(), c);
            return c;
        } catch (RegistryError | IllegalArgumentException e) {
            rejected.add(new Rejection(e.getMessage(), turtle.substring(0, Math.min(80, turtle.length()))));
            return null;
        }
    }

    /**
     * InForce(a,t): contracts bound to the agent plus all ancestors, on every chain.
     * A chain with a missing link is not in force at all (fail-safe).
     */
    public List<Contract> inForce(String agent) {
        Map<String, Contract> result = new LinkedHashMap<>();
        String own = designated.get(agent);
        if (own == null || !contracts.containsKey(own)) return List.of();   // fail-safe
        for (Contract c : contracts.values()) {
            if (!c.boundTo().contains(agent)) continue;
            List<Contract> chain = new ArrayList<>();
            Contract cur = c;
            boolean ok = true;
            while (cur != null) {
                chain.add(cur);
                if (cur.refines() == null) break;
                cur = contracts.get(cur.refines());
                if (cur == null) ok = false;
            }
            if (ok) {
                for (Contract x : chain) result.put(x.id(), x);
            } else if (c.id().equals(own)) {
                return List.of();                                          // designated chain broken
            }
        }
        if (!result.containsKey(own)) return List.of();
        List<Contract> out = new ArrayList<>(result.values());
        out.sort(Comparator.comparingInt(Contract::level).thenComparing(Contract::id));
        return out;
    }

    /** The norm with this id and the contract that holds it, or null. */
    public NormRef findNorm(String normId) {
        for (Contract c : contracts.values()) {
            Norm n = c.norm(normId);
            if (n != null) return new NormRef(c, n);
        }
        return null;
    }
}

package acgov;

import java.security.KeyPair;
import java.security.PrivateKey;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** The Acme scenario of the paper: principals, keys, signed contracts, one agent. */
public final class Scenario {
    public static final String AGENT = "ProcurementBot-17";

    /** id, kind, level, roles. */
    record PrincipalSpec(String id, String kind, int level, Set<String> roles) {}

    static final List<PrincipalSpec> PRINCIPALS = List.of(
            new PrincipalSpec("RootAuthority", "organization", 0, Set.of("ContractAuthority", "OverrideAuthority")),
            new PrincipalSpec("Acme", "organization", 0, Set.of()),
            new PrincipalSpec("Maria-Board", "human", 1, Set.of("OverrideAuthority")),
            new PrincipalSpec("Data-Protection-Officer", "human", 1, Set.of("ContractAuthority", "OverrideAuthority")),
            new PrincipalSpec("Head-of-Purchasing", "human", 2, Set.of("ContractAuthority", "OverrideAuthority")),
            new PrincipalSpec("Operator-Anna", "human", 4, Set.of("Operator", "OverrideAuthority")),
            new PrincipalSpec(AGENT, "agent", 5, Set.of()));

    /** (file, issuer) in registration order: parents before children. */
    static final List<String[]> CONTRACT_FILES = List.of(
            new String[] {"c_l0_constitution.ttl", "RootAuthority"},
            new String[] {"c_l2_purchasing.ttl", "Head-of-Purchasing"},
            new String[] {"c_l4_proc17.ttl", "Head-of-Purchasing"},
            new String[] {"c_dataowner.ttl", "Data-Protection-Officer"});

    /** The assembled system. */
    public record GovernedSystem(Wrapper wrapper, Map<String, PrivateKey> keys, TrustStore trust,
                                 ContractRegistry registry, Ontology ontology) {}

    private static Ontology sharedOntology;

    private Scenario() {}

    /** Original text of a contract file as shipped (classpath resource). */
    public static String contractText(String fileName) {
        return Ontology.resourceText("contracts/" + fileName);
    }

    /** The ontology is immutable, so it is parsed once and shared. */
    private static synchronized Ontology ontology() {
        if (sharedOntology == null) sharedOntology = new Ontology();
        return sharedOntology;
    }

    public static GovernedSystem build() { return build(Set.of(), Map.of()); }

    public static GovernedSystem build(Set<String> mutations) { return build(mutations, Map.of()); }

    /**
     * @param contractOverrides {file name: turtle text} to simulate edited or tampered files
     *                          WITHOUT re-signing them (the signature is always over the original file)
     */
    public static GovernedSystem build(Set<String> mutations, Map<String, String> contractOverrides) {
        return build(mutations, contractOverrides, false);
    }

    /** @param initiallyTainted the agent's context may hold personal data from the start (fail-safe) */
    public static GovernedSystem build(Set<String> mutations, Map<String, String> contractOverrides,
                                       boolean initiallyTainted) {
        Ontology ont = ontology();
        TrustStore trust = new TrustStore();
        Map<String, PrivateKey> keys = new LinkedHashMap<>();
        for (PrincipalSpec p : PRINCIPALS) {
            KeyPair kp = Crypto.keypairFromSeed("acme-demo-key::" + p.id());
            keys.put(p.id(), kp.getPrivate());
            trust.add(new Principal(p.id(), p.kind(), p.level(), p.roles(), kp.getPublic()));
        }

        ContractRegistry registry = new ContractRegistry(trust);
        for (String[] fi : CONTRACT_FILES) {
            String original = contractText(fi[0]);
            byte[] signature = Crypto.sign(keys.get(fi[1]), Crypto.utf8(original));   // issuer signs the original
            String presented = contractOverrides.getOrDefault(fi[0], original);
            registry.submit(presented, fi[1], signature);
        }

        registry.designate(AGENT, "C-Proc-17");
        Monitor monitor = new Monitor(ont, registry, trust, Crypto.utf8("tcb-internal-hmac-key"),
                Map.of(AGENT, "Purchasing"), mutations);
        Wrapper wrapper = new Wrapper(monitor, new Executor(monitor), new ApprovalService(registry, trust),
                registry, new Directories(), Map.of(AGENT, "Acme"),
                initiallyTainted ? Set.of(AGENT) : Set.of());
        return new GovernedSystem(wrapper, keys, trust, registry, ont);
    }
}

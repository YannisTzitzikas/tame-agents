package acgov;

import java.util.LinkedHashMap;
import java.util.Map;

/** Known principals and their public keys. */
public final class TrustStore {
    private final Map<String, Principal> principals = new LinkedHashMap<>();

    public void add(Principal p) { principals.put(p.id(), p); }

    public Principal get(String id) { return principals.get(id); }

    public boolean verify(String principalId, byte[] payload, byte[] signature) {
        Principal p = get(principalId);
        return p != null && p.publicKey() != null && Crypto.verify(p.publicKey(), payload, signature);
    }
}

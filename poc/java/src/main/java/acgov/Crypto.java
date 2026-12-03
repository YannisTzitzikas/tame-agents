package acgov;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.NamedParameterSpec;
import java.util.HexFormat;

/** SHA-256, HMAC-SHA256 and Ed25519 from the JDK (no third-party crypto). */
public final class Crypto {
    private static final HexFormat HEX = HexFormat.of();

    private Crypto() {}

    public static byte[] utf8(String s) { return s.getBytes(StandardCharsets.UTF_8); }

    public static String hex(byte[] b) { return HEX.formatHex(b); }

    /** Decodes hex; returns null if the text is not valid hex (a forged signature, say). */
    public static byte[] unhex(String s) {
        try {
            return HEX.parseHex(s);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    public static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    public static String sha256Hex(String s) { return hex(sha256(utf8(s))); }

    public static String hmacHex(byte[] key, String message) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return hex(mac.doFinal(utf8(message)));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * Deterministic Ed25519 key pair whose private key is SHA-256(seed), exactly as in the
     * Python PoC, so both implementations derive the same keys and signatures.
     * Deterministic keys keep the demo reproducible; real deployments use HSMs.
     */
    public static KeyPair keypairFromSeed(String seed) {
        byte[] priv = sha256(utf8(seed));
        SecureRandom fixed = new SecureRandom() {
            @Override
            public void nextBytes(byte[] bytes) {
                System.arraycopy(priv, 0, bytes, 0, bytes.length);
            }
        };
        try {
            KeyPairGenerator g = KeyPairGenerator.getInstance("Ed25519");
            g.initialize(NamedParameterSpec.ED25519, fixed);
            return g.generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    public static byte[] sign(PrivateKey key, byte[] payload) {
        try {
            Signature s = Signature.getInstance("Ed25519");
            s.initSign(key);
            s.update(payload);
            return s.sign();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    public static String signHex(PrivateKey key, byte[] payload) { return hex(sign(key, payload)); }

    public static boolean verify(PublicKey key, byte[] payload, byte[] signature) {
        if (key == null || signature == null) return false;
        try {
            Signature s = Signature.getInstance("Ed25519");
            s.initVerify(key);
            s.update(payload);
            return s.verify(signature);
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            return false;
        }
    }

    /** Raw 32-byte public key (little-endian point encoding), for cross-checking with Python. */
    public static String publicKeyHex(PublicKey key) {
        byte[] enc = key.getEncoded();          // X.509 SubjectPublicKeyInfo: 12-byte header + 32 bytes
        return hex(java.util.Arrays.copyOfRange(enc, enc.length - 32, enc.length));
    }
}

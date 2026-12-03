package acgov;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * One hash-chained audit entry. {@code data} is deliberately mutable so tests can tamper
 * with it and show that {@link AuditLog#verify} detects the change.
 */
public final class LogEntry {
    public final int i;
    public final String kind;
    public final int t;
    public final Map<String, Object> data;
    public final String prev;
    public final String hash;

    LogEntry(int i, String kind, int t, Map<String, Object> data, String prev, String hash) {
        this.i = i;
        this.kind = kind;
        this.t = t;
        this.data = data;
        this.prev = prev;
        this.hash = hash;
    }

    /** The hashed part of the entry. */
    public Map<String, Object> body() {
        return Json.obj("i", i, "kind", kind, "t", t, "data", data, "prev", prev);
    }

    public Map<String, Object> toJson() {
        Map<String, Object> m = new LinkedHashMap<>(body());
        m.put("hash", hash);
        return m;
    }

    @SuppressWarnings("unchecked")
    public LogEntry deepCopy() {
        return new LogEntry(i, kind, t, (Map<String, Object>) Json.deepCopy(data), prev, hash);
    }

    public Object get(String key) { return data.get(key); }
}

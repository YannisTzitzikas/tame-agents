package acgov;

import java.util.ArrayList;
import java.util.List;
import java.util.TreeMap;
import java.util.TreeSet;

/** Mutable bookkeeping of the wrapper: clock, spending, delegation, suspension, obligations. */
public final class WrapperState {
    public static final int MINUTES_PER_DAY = 1440;

    /** An obligation the wrapper could not fulfil yet. */
    public record Pending(String agent, String normId, int due, String ref) {}

    public int clock = 0;                                          // logical minutes
    public final TreeMap<String, Double> spentAgent = new TreeMap<>();   // key(agent, day) -> amount
    public final TreeMap<String, Double> spentUnit = new TreeMap<>();    // key(unit, day)  -> amount
    public final TreeMap<String, Double> delegated = new TreeMap<>();    // key(agent, day) -> budget
    public final TreeSet<String> suspended = new TreeSet<>();
    public List<Pending> pendingObligations = new ArrayList<>();
    public final TreeSet<String> tainted = new TreeSet<>();          // agents whose context may hold personal data

    public int day() { return clock / MINUTES_PER_DAY; }

    /** Map key for a (principal or unit, day) pair. */
    public static String key(String who, int day) { return who + "@" + day; }

    public double get(TreeMap<String, Double> m, String who, int day) {
        return m.getOrDefault(key(who, day), 0.0);
    }

    public void add(TreeMap<String, Double> m, String who, int day, double amount) {
        m.merge(key(who, day), amount, Double::sum);
    }

    public WrapperState copy() {
        WrapperState s = new WrapperState();
        s.clock = clock;
        s.spentAgent.putAll(spentAgent);
        s.spentUnit.putAll(spentUnit);
        s.delegated.putAll(delegated);
        s.suspended.addAll(suspended);
        s.tainted.addAll(tainted);
        s.pendingObligations = new ArrayList<>(pendingObligations);
        return s;
    }
}

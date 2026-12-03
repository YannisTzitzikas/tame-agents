package acgov;

/** What the monitor does when a norm blocks an action. */
public enum Remedy {
    BLOCK("Block"), ESCALATE("Escalate"), SUSPEND("Suspend");

    public final String label;

    Remedy(String label) { this.label = label; }

    public static Remedy of(String label) {
        for (Remedy r : values()) if (r.label.equals(label)) return r;
        throw new IllegalArgumentException("unknown remedy " + label);
    }
}

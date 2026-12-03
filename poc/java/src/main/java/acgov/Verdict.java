package acgov;

/** The monitor's verdict on a proposal. */
public enum Verdict {
    ALLOW("Allow"), DENY("Deny"), ESCALATE("Escalate");

    public final String label;

    Verdict(String label) { this.label = label; }
}

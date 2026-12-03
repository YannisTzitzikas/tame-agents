package acgov;

/** Impact of an action; drives the approval quorum (QUORUM_BY_RISK in the Python PoC). */
public enum Risk {
    LOW("Low", 1), MEDIUM("Medium", 1), HIGH("High", 2), CRITICAL("Critical", 3);

    public final String label;
    public final int quorum;

    Risk(String label, int quorum) { this.label = label; this.quorum = quorum; }
}

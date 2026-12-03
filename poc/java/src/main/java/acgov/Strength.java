package acgov;

/** Can a norm be lifted at run time by a human override? Inviolable = Hohfeld immunity. */
public enum Strength {
    INVIOLABLE("Inviolable"), OVERRIDABLE("Overridable");

    public final String label;

    Strength(String label) { this.label = label; }

    public static Strength of(String label) {
        for (Strength s : values()) if (s.label.equals(label)) return s;
        throw new IllegalArgumentException("unknown strength " + label);
    }
}

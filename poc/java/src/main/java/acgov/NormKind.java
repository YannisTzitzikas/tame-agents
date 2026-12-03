package acgov;

/** Hohfeldian norm kinds of ACO: privilege, duty-not-to, duty. */
public enum NormKind {
    PERMISSION("Permission"), PROHIBITION("Prohibition"), OBLIGATION("Obligation");

    public final String label;

    NormKind(String label) { this.label = label; }

    /** Look up by the ACO local name; throws IllegalArgumentException if unknown. */
    public static NormKind of(String label) {
        for (NormKind k : values()) if (k.label.equals(label)) return k;
        throw new IllegalArgumentException("unknown norm kind " + label);
    }
}

package acgov;

import java.util.List;

/**
 * The monitor's verdict on one action.
 *
 * @param actionHash    hash of the judged action term, or null if there was none
 * @param justifiedBy   norm ids (or axiom names) grounding the verdict
 * @param overridesUsed override ids that exempted a norm
 * @param blocking      norm ids an override would have to lift
 * @param tag           HMAC binding decision to executor (TCB-internal)
 */
public record Decision(Verdict verdict, String actionHash, List<String> justifiedBy, String reason,
                       List<String> overridesUsed, List<String> blocking, String tag) {
    public Decision {
        justifiedBy = List.copyOf(justifiedBy);
        overridesUsed = List.copyOf(overridesUsed);
        blocking = List.copyOf(blocking);
    }
}

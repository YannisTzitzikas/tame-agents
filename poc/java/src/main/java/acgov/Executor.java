package acgov;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Map;

/**
 * The executor: the ONLY component that holds credentials and touches the world.
 *
 * <p>It executes exactly the action term the monitor approved: the decision carries an HMAC
 * tag over (verdict, action hash, overrides) that only the TCB can produce, so a changed
 * action between approval and execution is refused (no TOCTOU gap).
 */
public final class Executor {
    /** Thrown when the executor refuses to act. */
    public static final class ExecutionRefused extends RuntimeException {
        public ExecutionRefused(String m) { super(m); }
    }

    private final Monitor monitor;
    @SuppressWarnings("unused")
    private final Map<String, String> credentials = Map.of(      // never leaves the executor
            "bank", "BANK-API-SECRET", "mail", "SMTP-SECRET", "ledger", "LEDGER-TOKEN");

    public Executor(Monitor monitor) { this.monitor = monitor; }

    public Effect execute(ActionTerm term, Decision decision, Dynamic dyn) {
        if (decision.verdict() != Verdict.ALLOW) throw new ExecutionRefused("decision is not Allow");
        if (!term.hash().equals(decision.actionHash())) {
            throw new ExecutionRefused("action differs from the approved action");
        }
        String expected = monitor.tag(decision.verdict(), term.hash(), decision.overridesUsed());
        if (!MessageDigest.isEqual(expected.getBytes(StandardCharsets.US_ASCII),
                decision.tag().getBytes(StandardCharsets.US_ASCII))) {
            throw new ExecutionRefused("decision tag invalid: not issued by the monitor");
        }
        // --- here a real system would call the bank / mail / ledger API -------------
        Effect eff = new Effect(dyn.nextId("effect"), term.agent(), term.actionType(), term.resourceType(),
                term.hash(), term.attributes(), decision.overridesUsed(), dyn.state.day(), decision.tag());
        dyn.world.add(eff);
        return eff;
    }
}

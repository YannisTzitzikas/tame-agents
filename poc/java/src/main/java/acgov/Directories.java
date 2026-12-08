package acgov;

import java.util.HashMap;
import java.util.Map;

/**
 * Trusted directories inside the TCB. Facts used in decisions come from here, never from the
 * LLM's text (Principle 4, hypothesis H2).
 */
public final class Directories {
    public final Map<String, String> vendorsByIban = new HashMap<>(Map.of(
            "DE89SOUTH001", "Southwind-Supplies", "FR76GLOBEX02", "Globex", "US33EVIL0666", "EvilCorp"));
    public final Map<String, String> regionByDomain = new HashMap<>(Map.of(
            "acme.eu", "EU", "globex.fr", "France", "ledger.acme.eu", "EU", "evil.us", "US", "initech.us", "US"));
    public final Map<String, String> labels = new HashMap<>(Map.of(
            "price_list.pdf", "Public", "invoice_4411.pdf", "Internal",
            "supplier_contacts.csv", "PersonalData"));
}

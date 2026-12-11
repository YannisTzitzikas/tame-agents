# acgov in Java

This is a Java port of the acgov proof of concept for *How Humans Could Tame AI Agents* (the Python original is in `../poc/`). It implements the same design:

- the LLM is an untrusted proposer that only hands the wrapper a JSON string;
- typed adapters derive every decision-relevant fact from trusted directories;
- a deterministic monitor applies axioms A1–A5 to signed ACO contracts;
- overrides need a human quorum, signed with Ed25519;
- an HMAC-tagged executor closes the TOCTOU gap;
- a hash-chained audit log exports to CIDOC CRM, CRMdig and CRMinf;
- a bounded model checker runs the real wrapper against a chaotic LLM.

The ontology and contracts are not copied. Maven packages `../poc/ontology/aco.ttl` and `../poc/contracts/*.ttl` as classpath resources, so both implementations read the same files.

## Requirements and running

You need JDK 21 or later and Maven 3.8 or later. The code is compiled with `--release 21` and tested with JDK 23. Dependencies:

- Apache Jena 4.10 (Turtle parsing, CRM export, SHACL validation with jena-shacl);
- Jackson 2.15 (JSON);
- JUnit 5 (tests).

Ed25519, SHA-256 and HMAC come from the JDK, so there is no third-party crypto.

Run from `poc/java/`:

```powershell
mvn -q test                                  # 89 tests, about 40 s
mvn -q compile exec:java                     # walkthrough, depth-4 model check and mutants (about 30 s)
mvn -q compile exec:java "-Dexec.args=--depth 5"
mvn -q compile exec:java "-Dexec.mainClass=acgov.DemoApp"   # demo app (GUI) at http://localhost:8765/
```

The demo writes `out/audit_log.json` and `out/audit_log_crm.ttl`.

## Conformance with the Python implementation

The port is behaviour-for-behaviour, and three tests check it against the Python implementation:

- **Same keys and signatures.** Private keys are `SHA-256(seed)`, as in Python, and Ed25519 is deterministic. Java therefore derives the same public keys and produces the same signatures as the Python `cryptography` package.
- **Same state space.** At depth 4, the correct monitor gives **15,634 distinct states and 44,775 transitions** with no violations, exactly the numbers of `demo.py`. The duplicate-state key is the same abstraction in both, so this number would very likely change if any decision differed.
- **Same counterexamples.** Every safety mutant is caught with the same shortest counterexample as in Python:
  - `ignore_prohibitions`, `skip_signature_check`, `no_budget_partition`, `exempt_inviolable`, `ignore_override_uses` and the wrapper mutant `no_taint` (taint not recorded after a read of personal data) are caught;
  - `own_contract_only` violates nothing on this scenario.

The demo transcript matches `../poc/out/demo_output.txt`: the same verdicts and reasons, 34 audit entries and 334 CRM triples.

Some things are deliberately different:

- **Hashes.** Action and log hashes are SHA-256 over canonical JSON, but the JSON is formatted differently, so the hex values differ from Python's. They are consistent within each implementation.
- **Random walks.** They use `java.util.Random`, so the sequences differ from Python's.
- **nuXmv export.** `acgov.smvexport` is not ported. The unbounded nuXmv proof is generated from the Python code; because the Java monitor reaches the same state space, that proof covers the same decision logic.

## Classes and the paper

| Paper | Class |
| --- | --- |
| §5 ACO type thesaurus (E55 Types, P127) | `Ontology` |
| §5.1 SHACL shapes for contracts | `Shapes` (tests in `OntologyTest`) |
| §5.5 contracts, controlled natural language | `Contracts`, `Contract`, `Norm`, `Condition` |
| §5.4 axioms A1–A5, P10 fail-safe | `Monitor` |
| P4/H2 semantic grounding; §13 information flow (taint, templates) | `Adapters`, `Directories`, `ActionTerm`, `Wrapper` |
| §7 override protocol | `ApprovalService`, `OverrideRecord`, `ApprovalRequest` |
| §8 governance plane, manifest | `ContractRegistry`, `TrustStore`, `Principal` |
| §8 executor (TOCTOU, HMAC tags) | `Executor` |
| §8 audit plane, §5.6 CRM export | `AuditLog`, `LogEntry` |
| bounded obligations, suspension | `Wrapper`, `WrapperState` |
| §6.3 design-time checks | `Checks` |
| §6.1 Proposition 1, mutants | `ModelCheck` |
| scenario, walkthrough | `Scenario`, `Demo` |
| demo app (GUI; same web files, scenarios and JSON API as `poc/poc/demoapp`) | `DemoSession`, `DemoApp` |

The ACO class *Override* is `OverrideRecord` in Java, because `Override` would shadow `java.lang.Override` throughout the package.

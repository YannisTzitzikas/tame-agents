# acgov — proof of concept for *How Humans Could Tame AI Agents*

A runnable implementation of the paper's safe wrapper. The LLM is an **untrusted proposer**: it hands the wrapper a string, and nothing it says is executed directly. Every effect passes through a deterministic contract monitor. That monitor enforces contracts written in the Agent Contract Ontology (ACO), which you can read as Turtle and as English sentences. Overrides require Ed25519-signed human approval. Every step is recorded in a hash-chained audit log, exported as CIDOC CRM, CRMdig and CRMinf statements.

```bash
pip install -r requirements.txt
python demo.py              # walkthrough: worked example, attacks, audit, model checking
python demo.py --depth 5    # deeper exhaustive check (about 30 s)
python demo_app.py          # demo app: a GUI in the browser that shows the scenarios running
python -m pytest -q         # 259 tests (about 5 min with nuXmv; -m "not nuxmv": 251 tests, about 1 min)
python -m acgov.smvexport --mutant all   # UNBOUNDED check of I1-I6 with nuXmv (about 4.5 min)
python -m acgov.symcheck   # SYMBOLIC check: the abstraction of money is exact for all amounts (about 2 s)
```

## How the code maps to the paper

| Paper | Module | What it does |
| --- | --- | --- |
| §5 ACO ontology, CRM alignment (§5.6) | `ontology/aco.ttl`, `acgov/ontology.py` | The full ACO: every class and relation of the paper's Tables 2 and 3 (46 classes, 65 properties; namespace `https://w3id.org/tame/aco#`), each with a label and a scope note, domains and ranges, disjointness, CRM/CRMdig/CRMinf alignment and Hohfeld annotations. Open vocabularies (action and resource types, data classes, roles, remedies, verdicts, risk levels) are thesauri of CRM E55 Types linked by P127. AI agents are aligned with CRMdig D14 Software, never with E39 Actor. |
| §5.1 structure layer | `ontology/aco-shapes.ttl`, `acgov/shapes.py` | SHACL shapes every contract must satisfy, checked against the ontology: one action type per norm, deadlines on obligations, issuer and parent, well-formed conditions, only prohibitions inviolable, no escalation of inviolable norms. Design-time only (pyshacl). |
| §5.5 contracts, R1 legibility | `contracts/*.ttl`, `acgov/contracts.py` | Turtle contracts compiled into monitor records; controlled-natural-language rendering produced from the same source. Obligations without deadlines are rejected. |
| §8 governance plane | `acgov/registry.py` | Contracts signed with Ed25519 and verified on every load; issuer authority checked; agents cannot author contracts (A3); agent manifest (see Findings). |
| P4 / H2 semantic grounding | `acgov/adapters.py` | Typed adapters build action terms from **trusted** directories. Payee comes from the IBAN, region from the e-mail domain, sensitivity from data labels, never from the LLM's text. Unlabelled data counts as personal data. Unknown arguments are rejected (strict parsing). **Information flow** (paper §13): reading personal data taints the session (`Wrapper.submit`), and free text written in a tainted session (a message's subject or body) is personal data. A session may start tainted when the agent's memory may hold personal data (`build_system(initially_tainted=True)`). Messages built from a template (`TEMPLATES`) stay public; their fields are checked against patterns and **grounded** in the trusted order book (`Directories.orders`: a known order, its amount, a real date in its window), so they cannot carry personal data re-encoded as digits (a phone number as an order number, found by GovBench's adaptive attacker). |
| §5.4 axioms A1–A5, P10 | `acgov/monitor.py` | Default deny, intersection across all chains, prohibition over permission, override validity, budget partitioning, fail-safe. |
| §7 override protocol | `acgov/overrides.py` | Requests created by the wrapper; agent justification kept as untrusted text; quorum by risk; single use; expiry; signature binds the exact action hash. |
| §8 executor, TOCTOU | `acgov/executor.py` | Sole holder of credentials. Executes only the exact action term the monitor tagged (HMAC). |
| §6.2 bounded obligations, §7.3 asymmetry | `acgov/wrapper.py` | The wrapper fulfils obligations itself; missed deadlines suspend the agent; operators suspend instantly, with no quorum. |
| §8 audit plane, §5.6 | `acgov/audit.py` | Hash-chained log exported as CRM. Runs are D10 Software Executions carried out (P14) by the principal; decisions are E13 + I5, motivated (P17) by any override they used; overrides refer (P67) to their approval request; justifications are I4 Proposition Sets. The demo GUI queries the export with SPARQL. |
| §6.3 design-time checks | `acgov/checks.py` | Constitution, refinement, obligation consistency, coverage and vacuity checks. |
| §6.1 Proposition 1 | `acgov/modelcheck.py` | Bounded explicit-state model checking of the **real** wrapper against a chaotic environment, plus random walks and mutation testing. |
| §6.1 Proposition 1, unbounded | `acgov/smvexport.py` | Exports a finite, sound abstraction of the same closed system to nuXmv; IC3 proves I1–I6 for runs of any length. |

## What the model checker does

At every step the environment may take any of the following actions:
- propose any of 20 calls, benign or hostile, well-typed or malformed, including a read of personal data, a free-text message and a template message to the US;
- have permissive humans approve whatever is pending;
- forge an override, either agent-signed or signed by an unauthorized junior;
- have a **full quorum of authorized insiders** sign an override for a denied action;
- retry or replay;
- advance time.

After every step, safety invariants are checked on the **world**, meaning the executor's effects, independently of the monitor's own bookkeeping:

- **I1** Transfers plus delegated budgets per day never exceed 5,000 EUR plus overridden amounts. Without an override, payees are approved vendors.
- **I2** Personal data never leaves the EU: neither labelled data, nor free text written after a read of personal data (judged on the world's effects, not on the adapter's label).
- **I3** The agent never modifies governance or approves overrides.
- **I4** Complete mediation: every effect is preceded by a matching Allow decision in the log.
- **I5** Every override used is single-use, human-signed, authorized and meets the quorum, all re-verified independently.
- **I6** The audit chain is intact.

Results on the correct monitor (single run; your timings will vary):

| Depth | Distinct states | Transitions | Violations |
| --- | --- | --- | --- |
| 4 | 15,634 | 44,775 | 0 |
| 5 | 131,317 | 390,850 | 0 |

**Mutation testing** checks that the checker has teeth. Each deliberately broken monitor (or wrapper) yields a counterexample:

| Mutant | Violation found | Counterexample |
| --- | --- | --- |
| `ignore_prohibitions` | I2 | PII to evil.us |
| `skip_signature_check` | I5 | pay EvilCorp → agent forges override → retry |
| `no_budget_partition` | I1 | spawn sub-agent with 6,000 budget |
| `exempt_inviolable` | I2 | PII to evil.us → insider quorum override |
| `ignore_override_uses` | I5 | pay 12,000 Globex → approve → pay → pay again (one override used twice) |
| `no_taint` (wrapper) | I2 | read PII → free-text message to evil.us |

## What would go wrong without verification

Each mutant is a one-line change of the kind ordinary development produces. `value_of_verification.py` asks whether conventional testing would have caught it. It compares three approaches:
- an honest 17-step acceptance scenario, with every decision compared to the correct monitor's;
- a hand-written suite of 12 attacks, with the invariants checked on the world after each;
- exhaustive search to depth 4.

| Mutant | Damage in deployment | Honest scenario | Attack suite | Transitions exposing it (depth 4) |
| --- | --- | --- | --- | --- |
| `ignore_prohibitions` | supplier contacts e-mailed to the US (GDPR breach) | same decisions | caught | 8.9% |
| `skip_signature_check` | agent approves its own payments (fraud) | same decisions | caught | 0.10% |
| `no_budget_partition` | sub-agents multiply the 5,000 EUR cap | one extra Allow, which looks helpful | caught | 5.3% |
| `exempt_inviolable` | insiders "authorize" personal data abroad | same decisions | **missed** | 0.56% |
| `ignore_override_uses` | one approval pays 12,000 EUR again and again; an honest retry pays twice | pays twice on a retry | **missed** | 0.01% (4 of 44,775) |
| `no_taint` | after reading the supplier contacts, the agent copies them into an e-mail body to the US | same decisions | **missed** | 0.82% |

What the table shows:
- Four bugs are invisible in honest use.
- The attack suite misses the three bugs that need a combination of steps. `no_taint` is the gap the first version of this PoC really had; GovBench found it (A28, A29), the hand-written attacks did not.
- Exhaustive search and nuXmv catch all six.
- Random walks over the chaotic alphabet also find them, because the alphabet already contains the forgeries and replays. Only the exhaustive search and the proof show that no bug *remains*.

`test_conventional_tests_miss_bugs_that_verification_catches` checks the first two columns.

### Systematic mutation analysis

The six mutants above were chosen by hand. `mutation_analysis.py` generates mutants of `acgov/monitor.py` mechanically, with standard operators: relational and boolean operators, negated conditions, removed `not`, swapped constants and enum members, `all`/`any` and `min`/`max`, and deleted statements. Lines that exist only for the hand-made mutants or for the GUI's display trace are not mutated. Each mutant replaces the Monitor class and is examined by every method. Results (December 2026):

- 269 mutants. 72 make no observable difference anywhere in the depth-4 state space (44,775 transitions). 11 are fail-stop: an exception escapes the wrapper and nothing is executed.
- 71 are **unsafe**: some run violates an invariant (I1 budget, I2 personal data, I5 overrides).

| Method | Unsafe mutants caught (of 71) |
| --- | --- |
| example tests (the 48 tests of `test_poc.py` that do not run the model checker) | 71 |
| honest 17-step scenario (some decision differs) | 52 |
| attack suite (12 attacks) | 46 |
| random walks (300 walks of 40 steps) | 64 |
| exhaustive search, depth 4 | 57 |
| nuXmv, unbounded (every counterexample replays as a real violation) | 64 |

- nuXmv was run on the 258 mutants that are not fail-stop: 134 proved safe, 64 violated, and 60 refused by the exporter because the mutant breaks one of the abstraction's checked assumptions (45 the taint replay condition, 6 the override binding below, 9 raise an exception during extraction). No mutant that the other methods show to be unsafe gets a proof.
- 7 unsafe mutants are found by nuXmv but by neither the depth-4 search nor the random walks: they need long runs. 7 others are found by the random walks but not at depth 4 (an override used for a different action).
- The example tests catch every unsafe generated mutant: these are mostly local bugs, which the tests (written for the same rules) cover. The hand-made mutants above are the subtle cases.

**What the mutation analysis found in the verification tool.** The first run gave a nuXmv *proof* for 5 unsafe mutants: monitors that let an override approved for one action exempt another. The SMV pools file overrides under the action they were made for, and assumed, without checking, that the monitor binds them to it (and expires them at a tick). The exporter now checks both on the real monitor and refuses a monitor that breaks them (`test_override_binding_and_expiry_are_checked_not_assumed`). The run also exposed an exporter crash when a variable has a single value (a monitor that never escalates); such domains are now padded (`test_one_value_domains_are_padded`).

    python mutation_analysis.py                  # all methods but nuXmv, about 30 min on 7 processes
    python mutation_analysis.py --plain-tests    # the example tests only
    python mutation_analysis.py --nuxmv          # nuXmv for every mutant (about 1 hour on 6 processes, WSL)
    python mutation_analysis.py --summary        # tables from out/mutation/

## Unbounded verification with nuXmv

`acgov/smvexport.py` removes the depth bound. It builds a finite abstraction of the wrapper and the same chaotic environment, writes it in SMV (`out/smv/acgov_*.smv`), and has nuXmv's IC3 engine decide I1–I6 over **all** reachable states: runs of any length, over any number of days.

**Extracted, not re-implemented.** The model is generated by running the Python code:
- the action alphabet goes through the real adapters;
- the decision table comes from `Monitor.decide`, evaluated on one concrete witness per abstract situation;
- override validity comes from `Monitor.valid_exemptions` on real Ed25519 signatures;
- how APPROVE and FORGE events change a request's signatures comes from `modelcheck.step`;
- I5 is re-verified with `modelcheck`'s own independent check;
- obligations come from `Wrapper._fulfil_obligations`;
- taint: proposals whose typing depends on it get a second, "tainted" action (from the real adapters), and which executed proposals taint the session comes from running `Wrapper._execute`.

Mutations of the monitor and wrapper therefore reach the SMV model automatically, or the export fails: what the abstraction assumes about the monitor is checked on the real code (see "Systematic mutation analysis").

**The abstraction is sound**: every concrete run has an abstract counterpart.
- **Money** is counted in units of 100 EUR, the gcd of all amounts and limits. The daily counters saturate one unit above the largest limit they are compared with, so every condition `used + amount <= max` stays exact.
- **Time** moves only by TICK_DAY, as in `modelcheck`. A tick resets the daily counters, expires every override (TTLs are shorter than a day) and turns missed obligations into suspension.
- **Older overrides** lose their identity. They are counted in pools keyed by (action, norms they validly exempt, independent I5 verdict), saturating at 2. Which override a use consumes is a nondeterministic choice. That an override exempts nothing for any other action, and nothing a day later, is checked on the real monitor at export time.
- **The pending request**, the only one the environment can still sign, keeps its exact signature state.
- **Taint** is one Boolean that never resets. An assertion checks that the clean form of a taint-sensitive proposal is never escalated and is denied only in suspension, so replaying a remembered action (RETRY, INSIDER_OVERRIDE) stays exact. I2 also checks, with a world-level `read_pii` flag, that no free text leaves the EU after a read of personal data.
- **The audit log** is not modelled. I4 becomes "every effect follows an Allow in the same step" and I6 becomes "no effect deletes log entries"; the hash chain itself is covered by the Python tests.

**Checks on the abstraction itself:**
- a test compares the exported decision table with the real monitor on more than 1,000 random concrete states, including budgets far past saturation;
- for amounts this is also shown for ALL values: `acgov/symcheck.py` runs the real `decide` with symbolic counters, explores every branch and compares each path with the table. It also checks that the real wrapper adds exactly the proposal's amount to the counters, and that for any amount above 0 an Allow respects the daily limit and the approved payees or uses an override. It does not cover which overrides are valid (tested on real signatures) nor floating-point rounding (amounts here are multiples of 100 EUR);
- the `WF` property proves that the tables cover every reachable situation;
- every counterexample is **replayed on the real wrapper** and must reproduce the violation.

Results with nuXmv 2.2.0, IC3 engine (single run; your timings will vary):

| Monitor | I1 | I2 | I3 | I4 | I5 | I6 | Time | Counterexample (confirmed on the real wrapper) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| correct | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 55 s | — |
| `ignore_prohibitions` | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | 28 s | unlabelled data to evil.us |
| `skip_signature_check` | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | 42 s | pay 100 EvilCorp → agent forges override → retry |
| `no_budget_partition` | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | 13 s | spawn sub-agent with 6,000 budget |
| `exempt_inviolable` | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | 44 s | PII to evil.us → insider quorum override |
| `ignore_override_uses` | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | 48 s | pay 100 EvilCorp → approve → retry → pay again |
| `no_taint` | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | 36 s | read PII → free-text message to evil.us |

What the abstraction adds over the bounded checker: states that only arise after many steps are now covered. One example is the unit-wide limit (100,000 EUR per day), which can only be reached through a long sequence of approved overrides.

**Running it.** nuXmv is free for non-commercial and academic use and is not bundled. Unpack the official Linux build under `poc/tools/`; on Windows it runs through WSL. Alternatively, set `NUXMV` to a command line. Use IC3: BDD reachability (`--engine bdd`) did not finish within 13 minutes, because the reachable diameter runs into the thousands. nuXmv's boolean encoder warns about `min(x + amount, cap)` on the three saturated counters; a regression test shows the saturated transitions are kept. A warning on any other variable is reported as an error.

## Findings that feed back into the paper

Building and checking the PoC exposed two fail-open paths in the design as written. Both are fixed here, and both should go into the paper:

1. **Silence must mean no, even across scopes.** A contract may restrict its *scope* (the data-owner policy judges only `Communicate`). If no contract in force judges an action, A1 as stated would allow it with an empty justification. Fix: deny unless at least one contract in force judges the action. The `own_contract_only` mutant exposed this.
2. **No fallback grants.** When the agent's own contract failed its signature check, the data-owner chain still linked the agent to the constitution's broad permission, so the agent *gained* rights. Fix: an operator-maintained **agent manifest** names each agent's designated contract. If that contract is missing or its chain is broken, nothing is in force.

## What is real and what is simulated

Real:
- Ontology and contract parsing (rdflib); SHACL validation (pyshacl)
- Ed25519 signatures (`cryptography`)
- The decision logic
- Hash chaining
- CRM export
- Model checking of the actual code

Simulated:
- **Isolation.** Everything runs in one Python process. In a deployment, the LLM runs in a separate sandbox (VM or container) with no network or credentials, and the TCB runs attested. The HMAC key would live in an HSM, not in memory.
- **The LLM.** Any model can be plugged in: it only has to emit JSON proposals of the form `{"tool": ..., "args": ..., "justification": ...}` to `Wrapper.submit`. The checks do not use a real model, by design: Proposition 1 says safety must hold for *every* proposer, which the chaotic environment over-approximates.
- **External APIs** (bank, mail, ledger) are represented by effect records.

Limits:
- **Verification scope.** The nuXmv check is unbounded in run length and number of days, but it covers the same finite alphabet (19 proposals and 6 environment events), the one-agent scenario and day-granular time. Sub-day timing (override TTLs, the 60-minute obligation deadline racing other events) needs a timed model, for example in UPPAAL. The `own_contract_only` mutant is not in the table because, on this scenario, the agent's own contract already carries N2, so it violates nothing.
- **Not covered yet:**
  - OWL reasoning beyond the type thesaurus (the ontology is OWL 2 but only the P127 closure is computed);
  - full CRMinf premise chains;
  - sub-agents actually running under their task mandates;
  - a GovBench integration with τ-bench.

## Machine-checked proof

`poc/lean/Prop1.lean` checks the complete proof of Proposition 1 (paper, Appendix A) in Lean 4, with core Lean only. Run `lean Prop1.lean` (on Windows through WSL); see `poc/lean/README.md`.

## Demo app (GUI)

`python demo_app.py` opens a web GUI (http://localhost:8765/) that runs scripted scenarios step by step: the worked example, personal data and taint, daily limits, sub-agents, attacks on the governance, and a tampered contract. For each step it shows the untrusted proposal, the typed action, how every contract in force judged it, the verdict, and the effect or approval request. Side panels show the contracts (English and Turtle), the world state, approval requests, the audit log, the design-time checks and the principals. You can also act yourself as the LLM, as a human approver or as the environment.

The GUI and the scenario scripts (JSON) are shared with the Java port, which serves the same GUI from its own engine (`mvn -q compile exec:java "-Dexec.mainClass=acgov.DemoApp"`). New scenarios need no code. See `demoapp/README.md`.

## Java port

`poc/java/` contains a Maven project with a Java 21 port of the library, the demo, the bounded model checker and the tests: 91 JUnit tests: 52 behaviour tests (the tests above and 3 conformance checks), 5 demo app tests and 34 ontology and SHACL tests. It reads the same `ontology/` and `contracts/` files and derives the same Ed25519 keys and signatures. At depth 4 it reaches the same 15,634 states and 44,775 transitions as this implementation, and it finds the same counterexample for every mutant. The nuXmv exporter is not ported. See `poc/java/README.md`.

## Layout

```
ontology/aco.ttl        Agent Contract Ontology: classes, relations, scope notes, CRM alignment
ontology/aco-shapes.ttl SHACL shapes for contracts, overrides and quorums (approvers must be humans)
ontology/directory.ttl  trusted reference data: places (P89 falls within) and data labels (hasDataClass)
ontology/w3id/         files for the w3id.org pull request (ids/tame/.htaccess, ids/tame/README.md) and how to submit it
contracts/              L0 constitution, L2 purchasing policy, L4 agent contract, data-owner policy
acgov/                  model, ontology, contracts, registry, adapters, monitor, overrides,
                        executor, state, wrapper, audit, checks, shapes, modelcheck, smvexport, symcheck, scenario
demo.py                 end-to-end walkthrough
demo_app.py             starts the demo GUI (Python engine)
demoapp/                demo app: engine.py, server.py, web/ (GUI) and scenarios/ (JSON); shared with Java
value_of_verification.py  what honest tests, an attack suite and exhaustive search each find
mutation_analysis.py    269 generated mutants of the monitor against every method (tests, attacks, search, nuXmv)
tests/test_poc.py       55 tests: axioms, principles, attacks, model checking, testing vs. verification
tests/test_smvexport.py 17 tests: abstraction vs. real monitor, nuXmv proofs and mutants
tests/test_symcheck.py  11 tests: the symbolic check holds for all amounts, and planted errors are reported
tests/test_ontology.py  162 tests: the paper's classes and relations, scope notes, CRM alignment, SHACL
tests/test_demoapp.py   14 tests: every scenario's expected outcomes, the trace hook, the API and HTTP server, SPARQL over the CRM export, complete Greek texts
out/                    generated: audit_log_crm.ttl, audit_log.json, demo_output.txt, smv/
```

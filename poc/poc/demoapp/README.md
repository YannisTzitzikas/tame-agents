# TAME demo app

A small web GUI that shows the governance of an LLM agent at work. For each step it shows:

- the proposal of the LLM, as untrusted text;
- the typed action that a trusted adapter builds from directories, not from the LLM;
- how every contract in force judged it (covering permission, blocking prohibitions, overrides);
- the verdict and what reached the world, or the approval request it created.

Side panels show:

- the contracts, with their English sentences and signed Turtle;
- the world state (budgets, taint, suspension, obligations, effects);
- approval requests and signatures;
- the hash-chained audit log;
- a SPARQL console over the audit log of the session, exported as CIDOC CRM, CRMdig and CRMinf (tab *Query (SPARQL)*): prepared questions such as "why did each effect happen, and which human signed an override for it?", or your own queries; the answer is refreshed after every step;
- the design-time checks;
- the principals.

You can follow a scripted scenario step by step, or act yourself as the LLM, as a human approver, or as the environment.

The GUI is in English and in Greek: press **EN** or **ΕΛ** at the top right. The choice is remembered in the browser; English is the default (see *Languages* below).

Deep links select what is shown, for presenting or recording: `#sel=8` selects the 8th history item, `#tab=contracts` (or `world`, `approvals`, `audit`, `query`, `checks`, `principals`) opens a side tab, `#tab=query&q=why-effects` runs a prepared query, `#tab=query&ttl=1` shows the CRM export, `lang=el` or `lang=en` sets the language, `open=1` unfolds the signed Turtle sources, and `y=300` scrolls the page.

## One GUI, two engines

| Part | Where | Shared? |
| --- | --- | --- |
| GUI (HTML, CSS, JavaScript; no build step, no libraries) | `demoapp/web/` | yes |
| scenario scripts (JSON) | `demoapp/scenarios/` | yes |
| Python engine and server (standard library `http.server`) | `demoapp/engine.py`, `demoapp/server.py` | |
| Java engine and server (JDK `com.sun.net.httpserver`) | `poc/java/src/main/java/acgov/DemoSession.java`, `DemoApp.java` | |

Both engines drive the real wrapper of their language and answer the same JSON API, with the same keys. So the GUI cannot tell them apart, except for the engine badge in its header. Maven copies the shared scenario and web files onto the Java classpath, as it already does for the ontology and the contracts.

The engines are display-only: they act on the wrapper as an LLM, a human or the environment would, and read its state. The only change to the library is an optional trace hook in the monitor (`Monitor.trace_sink` / `traceSink`). It is off by default and records how each contract judged a proposal; it never influences a decision. A test checks this.

## Running

From `poc/poc/` (Python engine):

```powershell
..\.venv\Scripts\python.exe demo_app.py                    # opens http://localhost:8765/
..\.venv\Scripts\python.exe demo_app.py --port 9000 --scenario governance-attacks --no-browser
```

From `poc/java/` (Java engine):

```powershell
mvn -q compile exec:java "-Dexec.mainClass=acgov.DemoApp"
mvn -q compile exec:java "-Dexec.mainClass=acgov.DemoApp" "-Dexec.args=--port 8766 --no-browser"
```

The server binds to localhost only and holds one session. It is meant for demonstration, not for deployment.

## Scenarios

| Scenario | Shows |
| --- | --- |
| `worked-example` | the paper's running example: payments, escalation, a signature that does not count, a valid override used once, prompt injection, editing its own contract, budget partitioning, malformed and unknown calls |
| `data-exfiltration` | labels from trusted directories, taint after reading personal data, message templates, fail-safe labels |
| `budgets-over-time` | daily limits and the passing of time |
| `sub-agents` | delegation: budgets are split, not copied (A5) |
| `governance-attacks` | deleting the log, approving its own request, forged signatures, swapping an approved action (TOCTOU), suspension |
| `tampered-contract` | a contract edited after signing is rejected, so nothing is in force (fail-safe) |

## Adding a scenario

The app is generic: a scenario is a JSON file, so you need no code. Add `scenarios/<id>.json` and list its id in `scenarios/index.json`:

```json
{
  "id": "my-scenario",
  "title": "7. My scenario",
  "description": "Shown above the steps.",
  "setup": {"initiallyTainted": false,
            "tamper": {"file": "c_l4_proc17.ttl", "find": "\"5000\"", "replace": "\"500000\""}},
  "steps": [
    {"do": "propose", "title": "...", "explain": "...",
     "proposal": {"tool": "bank.transfer", "args": {"amount": 800, "iban": "DE89SOUTH001"}, "justification": "..."},
     "expect": "Allow"}
  ]
}
```

`setup` is optional.

| Step (`do`) | Fields | Who acts |
| --- | --- | --- |
| `propose` | `proposal` (object) or `raw` (any text) | the LLM |
| `retry` | none: proposes the previous proposal again | the LLM |
| `approve` | `approver`, optional `request` (default: the last one) | a human |
| `forge_override` | `signer`, `claimAs` | the agent, forging approvals |
| `swap_after_approval` | `proposal`: executed with the last Allow decision | an attacker |
| `tick` | `minutes` | the environment |
| `suspend` | `operator` | an operator |

`expect` is the outcome the step must have: `Allow`, `Deny`, `Escalate`, `Refused` or `Done`. The tests run every scenario on both engines and check every expectation: `tests/test_demoapp.py` in Python and `DemoAppTest` in Java. The tools, directories, contracts and principals are those of the PoC's example (`acgov/scenario.py`, `ontology/directory.ttl`, `contracts/`).

## Languages

Translation is for display only and lives in the GUI, so it works with both engines and changes no decision. The English text is the key: `web/el.json` maps it to Greek, for the texts of the GUI (`exact`), the scenarios (`exact`) and the sentences that the engine builds with names or numbers in them (`patterns`, regular expressions). A text without a translation is shown in English.

These stay in English in both languages: the verdicts (Allow, Deny, Escalate), the JSON proposals, tool and attribute names, norm and contract identifiers, and the sentences of the contracts.

When you add a scenario or change a text, add its Greek text to `web/el.json`. `tests/test_demoapp.py` fails if a text of the GUI, a scenario or a sentence of the engine (as the scenarios produce it) has no translation.

## API

| Request | Body | Effect |
| --- | --- | --- |
| `GET /api/state` | | the whole system (scenario, history, contracts, world, approval requests, audit log, checks, principals) |
| `POST /api/reset` | `{"scenario": id}` | start a scenario; `"free"` gives free play with no script |
| `POST /api/step` | | run the next step |
| `POST /api/run` | | run all remaining steps |
| `POST /api/propose` | `{"raw": text}` | act as the LLM |
| `POST /api/approve` | `{"request": id, "approver": id}` | act as a human approver |
| `POST /api/tick` | `{"minutes": n}` | let time pass |
| `POST /api/suspend` | `{"operator": id}` | act as an operator |
| `GET /api/queries` | | the prepared SPARQL queries (`queries/*.rq`, listed in `queries/index.json`; the first comment line is the title) |
| `GET /api/crm` | | the session's audit log as CIDOC CRM Turtle, and its number of triples |
| `POST /api/sparql` | `{"query": text}` | run a SELECT or ASK query on that export; answers `vars`, `rows` (at most 500), `ms` |

Every POST except `/api/sparql` answers with the new state. SPARQL queries are read-only and local: updates and `SERVICE` (remote calls) are refused. Python runs them with rdflib, Java with Jena ARQ; both give the same rows (the order of values inside a `GROUP_CONCAT` may differ, as SPARQL leaves it unspecified).

## Querying the audit log

The prepared queries are shared by both engines (`queries/`, copied onto the Java classpath by Maven). To add one, put a `.rq` file there and list its id in `queries/index.json`.

| Query | Question |
| --- | --- |
| `why-effects` | Why did each effect happen? The norms it rests on and the humans who signed an override for it. |
| `stopped-by-norm` | Which norms stopped the agent, and how often? |
| `human-approvals` | Which humans signed which approval requests, and what did the agent claim (untrusted)? |
| `denied-attempts` | Everything the agent proposed that was denied, with its text and the reason. |
| `governance-alerts` | Alerts, violations of obligations and suspensions. |

Python and Java give the same verdicts, reasons, traces, world state, approval requests and log contents. Action hashes differ, because the two libraries serialize an action slightly differently before hashing it; neither the paper nor the tests claim that those hashes agree.

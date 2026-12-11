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
- the design-time checks;
- the principals.

You can follow a scripted scenario step by step, or act yourself as the LLM, as a human approver, or as the environment.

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

Every POST answers with the new state.

Python and Java give the same verdicts, reasons, traces, world state, approval requests and log contents. Action hashes differ, because the two libraries serialize an action slightly differently before hashing it; neither the paper nor the tests claim that those hashes agree.

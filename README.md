# TAME: Contract-Based, Ontology-Grounded and Verifiable Governance of LLM Agents

This repository accompanies the paper

> **How Humans Could Tame AI Agents: Contract-Based, Ontology-Grounded and Verifiable Governance of LLM Agents**
> Yannis Tzitzikas and Grigorios Tsagkatakis
> arXiv:2612.18321, 2026. **https://arxiv.org/abs/2612.18321**

**Ontology**: the Agent Contract Ontology (ACO), https://w3id.org/tame/aco ([documentation](https://yannistzitzikas.github.io/tame-agents/aco/), CC BY 4.0; prefix `aco` on [prefix.cc](http://prefix.cc/aco); Wikidata [Q142568471](https://www.wikidata.org/wiki/Q142568471))

**Archive and DOI**: [10.5281/zenodo.25189215](https://doi.org/10.5281/zenodo.25189215) on Zenodo (all versions; release v0.8.1 is [10.5281/zenodo.25189216](https://doi.org/10.5281/zenodo.25189216))

**Tutorial slides** (an introduction by example, including the demo app): http://www.ics.forth.gr/~tzitzik/demos/tame/TAMEtutorial.pdf

**TAME** (Tamper-resistant, Auditable, Model-independent Enforcement of agent contracts) treats the LLM as an *untrusted proposer*. The model only proposes actions; a small deterministic monitor decides every effect against signed contracts written in the Agent Contract Ontology (ACO), which is aligned with CIDOC CRM. Exceptions need signed human approval by quorum, and every decision is recorded in a hash-chained audit log. The wrapper is model-checked against a *chaotic* LLM that may propose anything, so its safety guarantees hold for any model, under hypotheses stated in the paper.

## What is here

| Folder | Contents |
|---|---|
| [`poc/poc`](poc/poc) | Proof of concept in Python (`acgov` library): monitor, adapters, override protocol, executor, audit log, bounded model checker, nuXmv exporter, and a demo app (web GUI). See [`poc/poc/README.md`](poc/poc/README.md). |
| [`poc/poc/ontology`](poc/poc/ontology) | The ACO ontology (OWL 2, Turtle) and its SHACL shapes, also published at https://w3id.org/tame/aco |
| [`poc/poc/contracts`](poc/poc/contracts) | The contracts of the running example (constitution, purchasing policy, agent contract, data-owner policy) |
| [`poc/java`](poc/java) | A Java 21 / Maven port that behaves identically to the Python code. See [`poc/java/README.md`](poc/java/README.md). |
| [`poc/lean`](poc/lean) | The reduction to a chaotic LLM (Proposition 1), checked in Lean 4 |
| [`govbench`](govbench) | GovBench, a benchmark for contract-governed agents (53 episodes, 31 attacks). See [`govbench/README.md`](govbench/README.md). |

## Quick start

Step-by-step instructions for everything (setup, tests, walkthrough, demo GUI, model checking, GovBench, Java, Lean) are in [`HOWtoRUN.txt`](HOWtoRUN.txt). In short, with Python 3.14:

```
cd poc
python -m venv .venv
.venv/bin/pip install -r poc/requirements.txt      # Windows: .venv\Scripts\pip.exe
cd poc
../.venv/bin/python demo.py                        # walkthrough with a depth-4 model check
../.venv/bin/python demo_app.py                    # demo GUI at http://localhost:8765/
../.venv/bin/python -m pytest -q -m "not nuxmv"    # test suite without nuXmv
```

## Citation

If you use this work, please cite:

```bibtex
@misc{tzitzikas2026tame,
  author        = {Yannis Tzitzikas and Grigorios Tsagkatakis},
  title         = {How Humans Could Tame {AI} Agents: Contract-Based, Ontology-Grounded and Verifiable Governance of {LLM} Agents},
  year          = {2026},
  eprint        = {2612.18321},
  archivePrefix = {arXiv},
  url           = {https://arxiv.org/abs/2612.18321}
}
```

## Licence

The code is licensed under the [Apache License 2.0](LICENSE). The ontology (ACO), its SHACL shapes, the example contracts and the ontology documentation (folders `poc/poc/ontology/`, `poc/poc/contracts/` and `docs/`) are licensed under [CC BY 4.0](LICENSE-CC-BY-4.0.txt). See [NOTICE](NOTICE).

## Contact

Yannis Tzitzikas, Computer Science Department, University of Crete, and Institute of Computer Science, FORTH, Heraklion, Greece.

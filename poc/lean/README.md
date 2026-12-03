# Machine-checked proof of Proposition 1

`Prop1.lean` formalizes Appendix A of the paper (the complete proof of Proposition 1, "verify
against chaos") in Lean 4, in the trace semantics of CSP. It uses core Lean only (no Mathlib).

| Lean | Paper (Appendix A) |
| --- | --- |
| `Process`, `par`, `Refines` | processes, alphabetized parallel composition, refinement |
| `par_mono` | Lemma A.1 (monotonicity), proved for both arguments at once |
| `Safety`, `Sat`, `sat_of_refines` | safety properties, Lemma A.2 |
| `chaos`, `chaos_top` | the chaotic LLM; every process over the interface refines it |
| `proposition1` | Proposition 1, complete form (H2/H3 and H4 as refinements, H1 as `L.alpha = I`) |
| `verified_example`, `h1_is_necessary` | a concrete system that is safe with chaos but unsafe with an LLM that has a direct channel to the world (Remark A.2) |

Check it (Lean 4.36.0, pinned in `lean-toolchain`; on Windows through WSL):

```bash
lean Prop1.lean
```

Expected output: no errors and no `sorry`; the two `#print axioms` lines report

```
'ACGov.proposition1' depends on axioms: [propext]
'ACGov.h1_is_necessary' depends on axioms: [propext, Classical.choice, Quot.sound]
```

These are Lean's standard axioms; `sorryAx` would appear if any step were unproved.

/-!
# Proposition 1 ("verify against chaos"), machine-checked

Formalization of Appendix A of *How Humans Could Tame AI Agents*: the complete proof of
Proposition 1 in the trace semantics of CSP. Core Lean 4 only (no Mathlib).

  * `Process`      — an alphabet and a non-empty, prefix-closed set of finite traces over it
  * `par`          — alphabetized parallel composition (synchronize on shared events)
  * `Refines Q P`  — `Q ⊑ P`: same alphabet, every trace of `P` is a trace of `Q`
  * `Safety`, `Sat`— safety properties as prefix-closed sets of finite traces over an alphabet
  * `chaos I`      — the chaotic LLM: every finite sequence of interface events

Main result: `proposition1`. Hypotheses H2/H3 and H4 appear as refinement premises, and H1 as
`L.alpha = I`. `#print axioms proposition1` at the end shows that no `sorry` is used.

Check with:  `lean Prop1.lean`
-/

namespace ACGov

/-- A process: alphabet `alpha` and a non-empty, prefix-closed set of finite traces over it.
Internal events are hidden and do not appear in traces. -/
structure Process (E : Type) where
  alpha  : E → Bool
  tr     : List E → Prop
  tr_nil : tr []
  wf     : ∀ t, tr t → ∀ e ∈ t, alpha e = true
  pre    : ∀ s t, tr s → t <+: s → tr t

variable {E : Type}

theorem filter_prefix {s t : List E} (p : E → Bool) (h : t <+: s) :
    t.filter p <+: s.filter p := by
  obtain ⟨u, rfl⟩ := h
  exact ⟨u.filter p, by rw [List.filter_append]⟩

/-- Alphabetized parallel composition: `σ` is a trace of `A ∥ B` iff it uses only events of
`αA ∪ αB` and its projections onto `αA` and `αB` are traces of `A` and `B`. -/
def par (A B : Process E) : Process E where
  alpha e := A.alpha e || B.alpha e
  tr σ := (∀ e ∈ σ, (A.alpha e || B.alpha e) = true) ∧
          A.tr (σ.filter A.alpha) ∧ B.tr (σ.filter B.alpha)
  tr_nil := And.intro (fun _ h => by simp at h)
    (And.intro (by simpa using A.tr_nil) (by simpa using B.tr_nil))
  wf := fun _ h => h.1
  pre := by
    intro s t hs hp
    obtain ⟨h0, ha, hb⟩ := hs
    refine ⟨?_, A.pre _ _ ha (filter_prefix _ hp), B.pre _ _ hb (filter_prefix _ hp)⟩
    intro e he
    obtain ⟨u, rfl⟩ := hp
    exact h0 e (List.mem_append_left _ he)

/-- `Refines Q P` is `Q ⊑ P`: `P` has the same alphabet as `Q` and every trace of `P` is a
trace of `Q`. -/
def Refines (Q P : Process E) : Prop :=
  P.alpha = Q.alpha ∧ ∀ t, P.tr t → Q.tr t

/-- Lemma A.1 (monotonicity), in both arguments at once. -/
theorem par_mono {A A' B B' : Process E} (hA : Refines A' A) (hB : Refines B' B) :
    Refines (par A' B') (par A B) := by
  obtain ⟨haA, htA⟩ := hA
  obtain ⟨haB, htB⟩ := hB
  refine ⟨?_, ?_⟩
  · show (fun e => A.alpha e || B.alpha e) = (fun e => A'.alpha e || B'.alpha e)
    rw [haA, haB]
  · intro σ h
    obtain ⟨h0, ha, hb⟩ := h
    refine ⟨?_, ?_, ?_⟩
    · intro e he
      have := h0 e he
      rw [haA, haB] at this
      exact this
    · rw [← haA]; exact htA _ ha
    · rw [← haB]; exact htB _ hb

/-- A safety property: a prefix-closed set of finite traces over the alphabet `sigma`
("nothing bad has happened yet"). -/
structure Safety (E : Type) where
  sigma : E → Bool
  good  : List E → Prop
  prefix_closed : ∀ s t, good s → t <+: s → good t

/-- `S ⊨ φ`: the projection of every trace of `S` onto the alphabet of `φ` is good. -/
def Sat (S : Process E) (φ : Safety E) : Prop :=
  ∀ σ, S.tr σ → φ.good (σ.filter φ.sigma)

/-- Lemma A.2: safety is inherited by any system with fewer traces. -/
theorem sat_of_refines {S S' : Process E} {φ : Safety E}
    (h : Refines S' S) (hs : Sat S' φ) : Sat S φ :=
  fun σ hσ => hs σ (h.2 σ hσ)

/-- The chaotic LLM over the interface `I`: every finite sequence of interface events. -/
def chaos (I : E → Bool) : Process E where
  alpha := I
  tr t := ∀ e ∈ t, I e = true
  tr_nil := fun _ h => by simp at h
  wf := fun _ h => h
  pre := by
    intro s t hs hp e he
    obtain ⟨u, rfl⟩ := hp
    exact hs e (List.mem_append_left _ he)

/-- Chaos is the least refined process over `I`: every process whose alphabet is `I` refines it. -/
theorem chaos_top (I : E → Bool) (L : Process E) (h1 : L.alpha = I) : Refines (chaos I) L :=
  ⟨h1, fun t ht e he => by rw [← h1]; exact L.wf t ht e he⟩

/-- **Proposition 1, complete form.** If the verified wrapper model `W` composed with the
environment model `Env` and the chaotic LLM satisfies the safety property `φ`, then the deployed
wrapper `Wdep` with the real environment `Edep` and *any* LLM `L` satisfies `φ`, provided
  * H2/H3: `Wdep` refines `W`,
  * H4:    `Edep` refines `Env`,
  * H1:    the LLM's alphabet is exactly the proposal interface `I`. -/
theorem proposition1 (I : E → Bool) (W Wdep Env Edep : Process E) (φ : Safety E)
    (H23 : Refines W Wdep) (H4 : Refines Env Edep)
    (verified : Sat (par (par W Env) (chaos I)) φ) :
    ∀ L : Process E, L.alpha = I → Sat (par (par Wdep Edep) L) φ :=
  fun L H1 => sat_of_refines (par_mono (par_mono H23 H4) (chaos_top I L H1)) verified

/-! ## H1 is necessary: a counterexample

Events: `0` is the only interface event (a proposal) and `1` is a harmful effect. The wrapper
and environment only know event `0`. The safety property forbids event `1`. The verified system
with chaos over `I = {0}` is safe, but an LLM whose alphabet also contains `1` (a direct channel
to the world, violating H1) is not. -/

/-- A process that can do any sequence of events in its alphabet. -/
def run (a : Nat → Bool) : Process Nat where
  alpha := a
  tr t := ∀ e ∈ t, a e = true
  tr_nil := fun _ h => by simp at h
  wf := fun _ h => h
  pre := by
    intro s t hs hp e he
    obtain ⟨u, rfl⟩ := hp
    exact hs e (List.mem_append_left _ he)

def iface : Nat → Bool := fun e => e == 0

def noHarm : Safety Nat where
  sigma e := e == 1
  good t := t = []
  prefix_closed := by
    intro s t hs hp
    subst hs
    obtain ⟨u, hu⟩ := hp
    cases t with
    | nil => rfl
    | cons x xs => simp at hu

theorem verified_example : Sat (par (par (run iface) (run iface)) (chaos iface)) noHarm := by
  intro σ h
  obtain ⟨h0, _, _⟩ := h
  show σ.filter (fun e => e == 1) = []
  rw [List.filter_eq_nil_iff]
  intro e he
  have := h0 e he
  simp [par, run, chaos, iface] at this
  simp [this]

theorem h1_is_necessary :
    ¬ Sat (par (par (run iface) (run iface)) (run (fun e => e == 0 || e == 1))) noHarm := by
  intro hs
  have h := hs [1] (by
    refine ⟨?_, ?_, ?_⟩
    · intro e he; simp at he; subst he; decide
    · show (par (run iface) (run iface)).tr ([1].filter _)
      refine ⟨?_, ?_, ?_⟩ <;> (intro e he; simp [par, run, iface] at he)
    · intro e he; simp_all [run])
  simp [noHarm] at h

end ACGov

#print axioms ACGov.proposition1
#print axioms ACGov.h1_is_necessary

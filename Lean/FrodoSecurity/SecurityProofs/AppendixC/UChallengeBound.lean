import SecurityProofs.AppendixC.UChallenge

/-! A stopped ideal experiment for the U-transform challenge replacement.
An ordinary query can hit an earlier challenge, and a challenge can hit either
an earlier ordinary query or another challenge. This includes honest internal reads. -/
namespace Frodo.Security.UChallenge
open OracleComp OracleSpec Games
open scoped Classical ENNReal
noncomputable section
variable {D K α : Type} [SelectableType K] [DecidableEq D]

def detectTree : FreeMonad (OracleQuery (PublicOracles ((D ⊕ D) →ₒ K))) α →
    Cache D K → Finset D → ProbComp Bool
  | .pure _, _, _ => pure false
  | .roll (.query (.inl n) t) k, ic, hidden =>
    (liftM (query (spec:=unifSpec) n t) : ProbComp _) >>= fun y => detectTree (k y) ic hidden
  | .roll (.query (.inr ()) addr) k, ic, hidden =>
    match (addr : D ⊕ D) with
    | .inl a =>
      if a ∈ hidden then pure true else
        match ic () a with
        | some y => detectTree (k y) ic hidden
        | none => ($ᵗ K) >>= fun y => detectTree (k y) (ic.cacheQuery () a y) hidden
    | .inr a =>
      if a ∈ hidden ∨ (ic () a).isSome then pure true else
        ($ᵗ K) >>= fun y => detectTree (k y) ic (insert a hidden)

def touch (p : Prog D K α) : ProbComp Bool := detectTree p.run ∅ ∅

private abbrev acc (p : ProbComp Bool) : ℝ := (probOutput p true).toReal

private theorem common_draw {X : Type} [Fintype X] (d : ProbComp X)
    (f g e : X → ProbComp Bool) (h : ∀ y, |acc (f y) - acc (g y)| ≤ acc (e y)) :
    |acc (d >>= f) - acc (d >>= g)| ≤ acc (d >>= e) := by
  simp only [acc, probOutput_bind_eq_sum_fintype, ENNReal.toReal_sum
    (fun _ _ => ENNReal.mul_ne_top probOutput_ne_top probOutput_ne_top), ENNReal.toReal_mul]
  rw [← Finset.sum_sub_distrib]
  apply (Finset.abs_sum_le_sum_abs _ _).trans
  apply Finset.sum_le_sum
  intro y _
  rw [← mul_sub, abs_mul, abs_of_nonneg ENNReal.toReal_nonneg]
  exact mul_le_mul_of_nonneg_left (h y) ENNReal.toReal_nonneg

private theorem stop (p q : ProbComp Bool) : |acc p - acc q| ≤ acc (pure true) := by
  have le (x : ProbComp Bool) : acc x ≤ 1 := by
    simpa [acc] using ENNReal.toReal_mono (by simp : (1:ℝ≥0∞) ≠ ⊤) (probOutput_le_one (oa:=x) (x:=true))
  have nn (x : ProbComp Bool) : 0 ≤ acc x := ENNReal.toReal_nonneg
  simp only [acc, probOutput_pure_self, ENNReal.toReal_one]
  change |acc p - acc q| ≤ 1
  rw [abs_le]
  constructor <;> linarith [le p, le q, nn p, nn q]

private def Agree (rc ic : Cache D K) (hidden : Finset D) :=
  ∀ a, a ∉ hidden → rc () a = ic () a

omit [SelectableType K] in
private theorem both_update {rc ic : Cache D K} {hidden : Finset D}
    (h : Agree rc ic hidden) (a : D) (v : K) :
    Agree (rc.cacheQuery () a v) (ic.cacheQuery () a v) hidden := by
  intro z hz
  by_cases e : z = a
  · subst z; simp
  · simpa [e] using h z hz

omit [SelectableType K] in
private theorem hide_update {rc ic : Cache D K} {hidden : Finset D}
    (h : Agree rc ic hidden) (a : D) (v : K) :
    Agree (rc.cacheQuery () a v) ic (insert a hidden) := by
  intro z hz
  simp only [Finset.mem_insert, not_or] at hz
  simpa [hz.1] using h z hz.2

private theorem local_gap [Fintype K] (p : Prog D K Bool) (rc ic : Cache D K) (hidden : Finset D)
    (h : Agree rc ic hidden) :
    |acc (close rc (erase false p)) - acc (close ic (erase true p))| ≤
      acc (detectTree p.run ic hidden) := by
  induction p using OracleComp.inductionOn generalizing rc ic hidden with
  | pure x => simp [close, detectTree, acc]
  | failure => simp [close, detectTree, acc, StateT.run'_eq, StateT.run_failure']
  | query_bind j t k ih =>
    simp only [erase, simulateQ_query_bind]
    cases j with
    | inl n =>
      change |acc (close rc ((liftM (liftM (query (spec:=unifSpec) n t) : ProbComp _) : PublicComp _ _) >>= _)) -
        acc (close ic ((liftM (liftM (query (spec:=unifSpec) n t) : ProbComp _) : PublicComp _ _) >>= _))| ≤
        acc ((liftM (query (spec:=unifSpec) n t) : ProbComp _) >>= fun y => detectTree (k y).run ic hidden)
      rw [close_draw, close_draw]
      exact common_draw _ _ _ _ (fun y => ih y rc ic hidden h)
    | inr j =>
      cases j
      cases t with
      | inl a =>
        change |acc (close rc (read a >>= _)) - acc (close ic (read a >>= _))| ≤ _
        change _ ≤ acc (detectTree (.roll (.query (Sum.inr ()) (Sum.inl a)) (fun y => (k y).run)) ic hidden)
        rw [detectTree]
        by_cases mem : a ∈ hidden
        · rw [if_pos mem]; exact stop _ _
        rw [if_neg mem]
        cases hit : ic () a with
        | some y =>
          rw [close_hit _ _ _ ((h a mem).trans hit), close_hit _ _ _ hit]
          exact ih y rc ic hidden h
        | none =>
          rw [close_miss _ _ ((h a mem).trans hit), close_miss _ _ hit]
          exact common_draw _ _ _ _ (fun y => ih y _ _ _ (both_update h a y))
      | inr a =>
        change |acc (close rc (read a >>= _)) - acc (close ic ((liftM ($ᵗ K)) >>= _))| ≤
          acc (if a ∈ hidden ∨ (ic () a).isSome then pure true else
            ($ᵗ K) >>= fun y => detectTree (k y).run ic (insert a hidden))
        by_cases flagged : a ∈ hidden ∨ (ic () a).isSome
        · rw [if_pos flagged]; exact stop _ _
        rw [if_neg flagged]
        have mem : a ∉ hidden := fun e => flagged (Or.inl e)
        have fresh : ic () a = none := by
          cases e : ic () a with
          | none => rfl
          | some v => exact False.elim (flagged (Or.inr (by simp [e])))
        rw [close_miss _ _ ((h a mem).trans fresh), close_draw]
        exact common_draw _ _ _ _ (fun y => ih y _ _ _ (hide_update h a y))

/-- The gap between a consistent final hash and fresh independent challenge keys
is bounded by the probability that the stopped ideal execution encounters an overlap. -/
theorem challenge_gap [Fintype K] (p : Prog D K Bool) :
    |(probOutput (world false p) true).toReal - (probOutput (world true p) true).toReal| ≤
      (probOutput (touch p) true).toReal :=
  local_gap p ∅ ∅ ∅ (fun _ _ => rfl)

end
end Frodo.Security.UChallenge

import SecurityProofs.AppendixC.UJointGame

/-! Probability that the first final-hash overlap is between two honest
challenges, including challenges issued to different users. -/
namespace Frodo.Security.URepeated
open Games OracleSpec OracleComp UChallengeGame UChallenge DeferredSampling
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 1600000
variable {D K α β : Type} [DecidableEq D] [SelectableType K]

/-- Score the first overlap exactly when the challenge address was previously
used by a challenge. An ordinary overlap ends the computation with false. -/
def firstTree (repeats : Bool) : FreeMonad (OracleQuery (PublicOracles ((D ⊕ D) →ₒ K))) α →
    UChallenge.Cache D K → Finset D → ProbComp Bool
  | .pure _, _, _ => pure false
  | .roll (.query (.inl n) t) k, cache, hidden =>
    (liftM (query (spec:=unifSpec) n t) : ProbComp _) >>= fun y => firstTree repeats (k y) cache hidden
  | .roll (.query (.inr ()) a) k, cache, hidden =>
    match (a : D ⊕ D) with
    | .inl a =>
      if a ∈ hidden then pure (!repeats) else
        match cache () a with
        | some y => firstTree repeats (k y) cache hidden
        | none => ($ᵗ K) >>= fun y => firstTree repeats (k y) (cache.cacheQuery () a y) hidden
    | .inr a =>
      if a ∈ hidden then pure repeats else if (cache () a).isSome then pure (!repeats) else
        ($ᵗ K) >>= fun y => firstTree repeats (k y) cache (insert a hidden)

abbrev watchTree {D K α : Type} [DecidableEq D] [SelectableType K] := @firstTree D K α _ _ true

abbrev otherTree {D K α : Type} [DecidableEq D] [SelectableType K] := @firstTree D K α _ _ false

def watch (p : Prog D K α) : ProbComp Bool := watchTree p.run ∅ ∅
def other (p : Prog D K α) : ProbComp Bool := otherTree p.run ∅ ∅

theorem first_draw (repeats : Bool) (d : ProbComp α) (f : α → Prog D K β) (cache : UChallenge.Cache D K) (hid : Finset D) :
    probOutput (firstTree repeats (((liftM d : Prog D K α) >>= f).run) cache hid) true =
      probOutput (d >>= fun a => firstTree repeats (f a).run cache hid) true := by
  induction d using OracleComp.inductionOn with
  | pure x => simp [firstTree]
  | failure => simp [firstTree, liftM_failure]
  | query_bind n z k ih =>
    change probOutput ((liftM (query (spec:=unifSpec) n z) : ProbComp _) >>= fun y =>
      firstTree repeats (((liftM (k y) : Prog D K α) >>= f).run) cache hid) true = _
    rw [bind_assoc]
    simp only [probOutput_bind_eq_tsum,ih]

private theorem split_draw (d : ProbComp X) (f g h : X → ProbComp Bool)
    (e : ∀ x, probOutput (f x) true = probOutput (g x) true + probOutput (h x) true) :
    probOutput (d >>= f) true = probOutput (d >>= g) true + probOutput (d >>= h) true := by
  simp only [probOutput_bind_eq_tsum,e,mul_add,ENNReal.tsum_add]

private theorem partition (p : FreeMonad (OracleQuery (PublicOracles ((D ⊕ D) →ₒ K))) α)
    (c : UChallenge.Cache D K) (hid : Finset D) :
    probOutput (detectTree p c hid) true = probOutput (watchTree p c hid) true + probOutput (otherTree p c hid) true := by
  induction p generalizing c hid with
  | pure => simp [detectTree,watchTree,otherTree,firstTree]
  | roll t k ih =>
    cases t with
    | query i x =>
      rcases i with n|j
      · exact split_draw _ _ _ _ (fun y => ih y c hid)
      · cases j
        rcases x with a|a
        · simp only [watchTree,otherTree]
          rw [detectTree,firstTree,firstTree]
          by_cases hh : a ∈ hid
          · simp [hh]
          · simp only [if_neg hh]
            cases hc : c () a with
            | some y => exact ih y c hid
            | none => exact split_draw _ _ _ _ (fun y => ih y _ _)
        · simp only [watchTree,otherTree]
          rw [detectTree,firstTree,firstTree]
          by_cases hh : a ∈ hid
          · simp [hh]
          · simp only [hh,false_or,if_false]
            split
            · simp
            · exact split_draw _ _ _ _ (fun y => ih y _ _)

/-- The two scores partition the stopped ideal game's original event. -/
theorem touch_split (p : Prog D K α) :
    probOutput (touch p) true = probOutput (watch p) true + probOutput (other p) true :=
  partition p.run ∅ ∅

end
end Frodo.Security.URepeated

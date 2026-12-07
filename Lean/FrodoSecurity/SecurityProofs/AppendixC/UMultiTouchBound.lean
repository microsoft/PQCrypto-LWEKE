import SecurityProofs.AppendixC.UMultiTouchBlacklist
import SecurityProofs.AppendixC.URepeated

/-! Disjoint overlap events on the actual Fig. 4 game, after bounding honest
repeated addresses on the shared table and applying the per-user blacklist. -/
namespace Frodo.Security.UMultiTouch
open OracleSpec OracleComp Games UChallengeGame DeferredSampling
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {PK SK M Salt C R K : Type}
  [Fintype M] [Fintype Salt] [Fintype C] [Fintype R] [Fintype K]
  [DecidableEq M] [DecidableEq Salt] [DecidableEq C] [DecidableEq R]
  [Nonempty M] [Nonempty Salt] [Nonempty R] [Nonempty K] [SelectableType K]
  [∀ j, SelectableType ((UJointGame.H M Salt C R K).range j)]

private theorem parts (p : ProbComp (Cert D)) :
    probOutput (Option.isSome <$> p) true =
      probEvent p (hasReason .candidate) + probEvent p (hasReason .incorrect) +
      probEvent p (hasReason .earlierSame) + probEvent p (hasReason .earlierOther) +
      probEvent p (hasReason .laterSame) + probEvent p (hasReason .laterOther) +
      probEvent p (hasReason .repeated) := by
  rw [probOutput_map_eq_tsum_ite]
  simp only [probEvent_eq_tsum_ite,← ENNReal.tsum_add]
  apply tsum_congr
  rintro (_ | ⟨r,a⟩)
  · simp [hasReason]
  · cases r <;> simp [hasReason]

/-- Probability of an individual cause of the first final-hash overlap for a
fixed G. Users' choices, keys, and the entire adaptive adversary remain live. -/
def event (P : STU.Base PK SK C M R) (G : M → Salt → R) (u cap : ℕ)
    (A : (Fin u → PK) → OracleComp (Source u M Salt C R K) Bool) (r : Reason) : ℝ :=
  (probEvent (diagnose (marked P G u cap A)) (hasReason r)).toReal

/-- Exact partition. Public queries take precedence if an address was queried
publicly and via decapsulation before its first challenge. Among earlier
decapsulations the recorded issuer is the most recent one. -/
theorem touch_six_events (P : STU.Base PK SK C M R) (G : M → Salt → R) (u cap : ℕ)
    (A : (Fin u → PK) → OracleComp (Source u M Salt C R K) Bool) :
    (probOutput (UChallenge.touch (labelled P G u cap A)) true).toReal =
      let e := event P G u cap A
      e .candidate + e .incorrect + e .earlierSame + e .earlierOther + e .laterOther + e .repeated := by
  rw [labelled_touch_eq,parts,later_same_zero,add_zero]
  simp [event,ENNReal.toReal_add,ENNReal.add_ne_top,probEvent_ne_top]

theorem repeated_le (P : STU.Base PK SK C M R) (G : M → Salt → R) (u cap : ℕ)
    (A : (Fin u → PK) → OracleComp (Source u M Salt C R K) Bool) :
    event P G u cap A .repeated ≤ ((u*cap).choose 2 : ℝ) / ((Fintype.card M:ℝ)*Fintype.card Salt) := by
  rw [event,repeated_eq,forget_marked]
  exact URepeated.repeated_bound P G u cap A

/-- A normalized multi-user KEM bound with five remaining events. Only a
different user's matching decapsulation can follow an honest challenge.
The birthday term counts repeated honest addresses across all users. -/
theorem indCCA_five_events (P : STU.Base PK SK C M R) (u cap : ℕ)
    (A : (Fin u → PK) → OracleComp (Source u M Salt C R K) Bool)
    (legal : probFailure (runROM (Games.indCCA (STU.u (STU.st P)) u cap A)) = 0) :
    Games.indAdvantage (runROM (Games.indCCA (STU.u (STU.st P)) u cap A)) legal ≤
      mean (fun g : M × Salt → R =>
        let e := event P (fun m s => g (m,s)) u cap A
        e .candidate + e .incorrect + e .earlierSame + e .earlierOther + e .laterOther) +
      ((u*cap).choose 2 : ℝ) / ((Fintype.card M:ℝ)*Fintype.card Salt) := by
  apply (UJointGame.indCCA_to_touch P u cap A legal).trans
  let tail := ((u*cap).choose 2 : ℝ) / ((Fintype.card M:ℝ)*Fintype.card Salt)
  let f := fun g : M × Salt → R =>
    let e := event P (fun m s => g (m,s)) u cap A
    e .candidate + e .incorrect + e .earlierSame + e .earlierOther + e .laterOther
  calc
    _ ≤ mean (fun g => f g + tail) := mean_le _ _ fun g => by
      rw [touch_six_events]
      exact add_le_add_right (repeated_le P _ u cap A) _
    _ = mean f + tail := by
      conv_rhs => rw [← mean_const (X:=M × Salt → R) tail]
      simp [mean, Finset.sum_add_distrib, add_div]

end
end Frodo.Security.UMultiTouch

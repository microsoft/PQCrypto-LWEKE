import SecurityProofs.Shared.JointROM
import SecurityProofs.AppendixC.UScoring

/-! The two public random oracles in Figure 4 can be sampled independently.
This connects the fixed-G challenge replacement to the same lazy game that the
adversary, challenger and key generation share. -/
namespace Frodo.Security.UJointGame
open OracleComp OracleSpec Games DeferredSampling UChallengeGame
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false

abbrev H (M Salt C R K : Type) := STU.Oracles M Salt C R K
variable {M Salt C R K α : Type}
private def pairTables : JointROM.Tables (H M Salt C R K) ≃
    ((M × Salt → R) × (Address M C Salt → K)) where
  toFun T := (T (.inl ()),T (.inr ()))
  invFun t
    | .inl () => t.1
    | .inr () => t.2
  left_inv T := by funext j; rcases j with ⟨⟩ | ⟨⟩ <;> rfl
  right_inv _ := rfl

private theorem fixed_eq (g : M × Salt → R) (f : Address M C Salt → K)
    (p : PublicComp (H M Salt C R K) α) :
    JointROM.fixed (pairTables.symm (g,f)) p = STU.evaluate (fun m s => g (m,s)) (fun m ct => f (m,ct)) p := by
  apply congrArg (fun impl => simulateQ impl p)
  apply QueryImpl.ext
  funext a z
  cases z with
  | query j t => rcases j with j | (⟨⟩ | ⟨⟩)
                 · rfl
                 · rcases t with ⟨m,s⟩; rfl
                 · rcases t with ⟨m,ct⟩; rfl

variable [Fintype M] [Fintype Salt] [Fintype C] [Fintype R] [Fintype K]
  [DecidableEq M] [DecidableEq Salt] [DecidableEq C] [DecidableEq R]
  [Nonempty M] [Nonempty Salt] [Nonempty R] [Nonempty K] [SelectableType K]
  [∀ j, SelectableType ((H M Salt C R K).range j)]

private instance finiteDom (j : Unit ⊕ Unit) : Fintype ((H M Salt C R K).domain j) := by
  rcases j with _ | _
  · exact inferInstanceAs (Fintype (M × Salt))
  · exact inferInstanceAs (Fintype (Address M C Salt))
private instance finiteRan (j : Unit ⊕ Unit) : Fintype ((H M Salt C R K).range j) := by
  rcases j with _ | _
  · exact inferInstanceAs (Fintype R)
  · exact inferInstanceAs (Fintype K)
private instance neRan (j : Unit ⊕ Unit) : Nonempty ((H M Salt C R K).range j) := by
  rcases j with _ | _
  · exact inferInstanceAs (Nonempty R)
  · exact inferInstanceAs (Nonempty K)

/-- Sample the coin-derivation table G eagerly and keep the final-hash table F lazy. -/
theorem averageG (p : PublicComp (H M Salt C R K) α) (x : α) :
    (probOutput (Games.runROM p) x).toReal =
      mean (fun g : M × Salt → R => (probOutput (Games.runROM (fixG (fun m s => g (m,s)) p)) x).toReal) := by
  rw [JointROM.runROM_as_mean]
  let e := pairTables (M:=M) (Salt:=Salt) (C:=C) (R:=R) (K:=K)
  let f := fun (T : JointROM.Tables (H M Salt C R K)) => (probOutput (JointROM.fixed T p) x).toReal
  have h : mean f = mean (fun t => f (e.symm t)) := by
    unfold mean
    rw [e.symm.sum_comp, Fintype.card_congr e]
  rw [show mean (fun T => (probOutput (JointROM.fixed T p) x).toReal) = mean f from rfl,h,mean_prod]
  apply congrArg mean
  funext g
  rw [MixedROM.runROM_as_mean (fixG (fun m s => g (m,s)) p) x]
  apply congrArg mean
  funext t
  simp only [f,e,fixed_eq]
  exact congrArg (fun q => (probOutput q x).toReal) (fixed_fixG (fun m s => g (m,s)) t p).symm

private theorem bool_mass (p : ProbComp Bool) :
    (probFailure p).toReal = 1 - (probOutput p true).toReal - (probOutput p false).toReal := by
  have h := congrArg ENNReal.toReal (probFailure_add_tsum_probOutput p)
  rw [tsum_fintype,Fintype.sum_bool,ENNReal.toReal_add probFailure_ne_top
    (ENNReal.add_ne_top.mpr ⟨probOutput_ne_top,probOutput_ne_top⟩),
    ENNReal.toReal_add probOutput_ne_top probOutput_ne_top,ENNReal.toReal_one] at h
  linarith

theorem averageG_abort (p : PublicComp (H M Salt C R K) Bool) :
    (probFailure (Games.runROM p)).toReal =
      mean (fun g : M × Salt → R => (probFailure (Games.runROM (fixG (fun m s => g (m,s)) p))).toReal) := by
  simp only [bool_mass,← mean_sub]
  rw [mean_const,averageG p true,averageG p false]

/-- Totality in the joint game implies totality at each G since the finite
uniform table law assigns positive mass to every table. -/
theorem complete_fixed (p : PublicComp (H M Salt C R K) Bool) (ok : probFailure (Games.runROM p) = 0)
    (g : M × Salt → R) : probFailure (Games.runROM (fixG (fun m s => g (m,s)) p)) = 0 := by
  let f := fun h : M × Salt → R => (probFailure (Games.runROM (fixG (fun m s => h (m,s)) p))).toReal
  have h : mean f = 0 := by simpa only [ok,ENNReal.toReal_zero] using (averageG_abort p).symm
  have card : (Fintype.card (M × Salt → R) : ℝ) ≠ 0 := by exact_mod_cast Fintype.card_ne_zero
  have sum : ∑ h, f h = 0 := (div_eq_zero_iff.mp h).resolve_right card
  have z := (Finset.sum_eq_zero_iff_of_nonneg (fun _ _ => ENNReal.toReal_nonneg)).mp sum g (Finset.mem_univ _)
  exact (ENNReal.toReal_eq_zero_iff _).mp z |>.resolve_right probFailure_ne_top

/-- Figure 4 for the untagged ST/U composition, with *both* public random
oracles lazy and the paper's normalized advantage. The right side is the
probability of reaching the stopped overlap, averaged over the independent G. -/
theorem indCCA_to_touch (P : STU.Base PK SK C M R) (users cap : ℕ)
    (A : (Fin users → PK) → OracleComp (Source users M Salt C R K) Bool)
    (ok : probFailure (runROM (Games.indCCA (STU.u (STU.st P)) users cap A)) = 0) :
    Games.indAdvantage (runROM (Games.indCCA (STU.u (STU.st P)) users cap A)) ok ≤
      mean (fun g : M × Salt → R => (probOutput (UChallenge.touch
        (labelled P (fun m s => g (m,s)) users cap A)) true).toReal) := by
  let p := Games.indCCA (STU.u (STU.st P)) users cap A
  let W := fun g : M × Salt → R => (probOutput (UScoring.score P (fun m s => g (m,s)) users cap A) true).toReal
  let T := fun g : M × Salt → R => (probOutput (UChallenge.touch (labelled P (fun m s => g (m,s)) users cap A)) true).toReal
  have E : (probOutput (runROM p) true).toReal = mean W := averageG p true
  rw [Games.indAdvantage_eq]
  change 2 * |(probOutput (runROM p) true).toReal - 1/2| ≤ mean T
  rw [E, ← mean_const (X:=M × Salt → R) (1/2), mean_sub]
  calc
    _ ≤ 2 * mean (fun g => |W g - 1/2|) := mul_le_mul_of_nonneg_left (abs_mean_le _) (by norm_num)
    _ = mean (fun g => 2 * |W g - 1/2|) := by simp only [mean,← Finset.mul_sum,mul_div_assoc]
    _ ≤ mean T := by
      apply mean_le
      intro g
      have complete := complete_fixed p ok g
      have h := UScoring.normalized_bound P (fun m s => g (m,s)) users cap A complete
      exact (Games.indAdvantage_eq (UScoring.score P (fun m s => g (m,s)) users cap A) complete).symm.le.trans h

end
end Frodo.Security.UJointGame

import SecurityProofs.AppendixC.UKeyPairBound
import SecurityProofs.AppendixC.UKeyPairSolver
import SecurityProofs.AppendixC.Lemma2Corrected

/-! Translate the ordered cross-user term to the success of an explicit one-key
Figure 6 adversary in the actual, shared two-oracle experiment. -/
namespace Frodo.Security.UKeySeparation
open Games OracleSpec OracleComp UChallenge STU DeferredSampling UMultiTouch UChallengeGame
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {PK SK C M S R K : Type} [DecidableEq C] [DecidableEq M]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [Fintype PK] [Fintype SK]

private abbrev success (p : ProbComp Bool) := (probOutput p true).toReal

private theorem avg_bind [Fintype X] (d : ProbComp X) (f : X → ProbComp Bool) :
    success (d >>= f) = ∑ x, (probOutput d x).toReal * success (f x) := by
  rw [success,probOutput_bind_eq_sum_fintype,ENNReal.toReal_sum (fun _ _ =>
    ENNReal.mul_ne_top probOutput_ne_top probOutput_ne_top)]
  simp only [ENNReal.toReal_mul]

private theorem avg_uniform [Fintype X] [Nonempty X] (f : X → ProbComp Bool) :
    success (Games.uniform X >>= f) = mean (fun x => success (f x)) := by
  letI := STChallenge.finiteSampler X
  exact uniform_then f true

private theorem sender (P : Base PK SK C M R) (f : PK → ProbComp Bool) :
    probOutput (keyDraw P >>= fun x => f x.1) true = probOutput (P.keygen >>= fun x => f x.1) true := by
  simp only [keyDraw,bind_assoc,pure_bind,probOutput_bind_eq_tsum]
  congr 1; funext x; congr 1
  rw [← probOutput_bind_eq_tsum,probOutput_bind_of_const _ _ _ _ (fun _ => rfl)]
  simp [STU.draw,Games.uniform]

theorem pairSuccess_fixed (P : Base PK SK C M R) (g : M × S → R) :
    success (fixed g (STSecret.game P true 1 1 (pairSolver P))) = pairSuccess P (fun m s => g (m,s)) := by
  rw [pairSolver_fixed]
  let f := fun pk => do
    let y ← keyDraw P
    let m ← Games.uniform M
    let s ← Games.uniform S
    return pairOutcome P g pk y m s
  change (probOutput (P.keygen >>= fun x => f x.1) true).toReal = _
  rw [← sender]
  change success (keyDraw P >>= fun x => f x.1) = _
  rw [avg_bind,pairSuccess]
  apply Finset.sum_congr rfl; intro x _
  congr 1; dsimp only [f]; rw [avg_bind]; apply Finset.sum_congr rfl; intro y _
  congr 1; unfold pairTest
  rw [avg_uniform]; simp_rw [avg_uniform]
  apply congrArg mean; funext m; apply congrArg mean; funext s
  unfold pairOutcome success
  split_ifs with h <;> simp [h]

variable [Fintype C] [Fintype R] [Fintype K] [DecidableEq S] [DecidableEq R]
  [Nonempty R] [Nonempty K] [SelectableType R] [SelectableType K]
  [∀ j, SelectableType ((Oracles M S C R K).range j)]

theorem pairSuccess_OW (P : Base PK SK C M R) :
    mean (fun g : M × S → R => pairSuccess P (fun m s => g (m,s))) =
      searchAdvantage (runROM (owPCA (st (K:=K) P) 1 1
        (fun pub => STSecret.withG (pairSolver (S:=S) P pub)))) := by
  rw [STSecret.game_secret]
  unfold searchAdvantage
  exact (congrArg mean (funext fun g => (pairSuccess_fixed P g).symm)).trans
    (MixedROM.runROM_as_mean (STSecret.game P true 1 1 (pairSolver (S:=S) P)) true).symm

/-- A fully adaptive CCA participant may schedule its challenges and choose
both endpoints after seeing replies. Count each ordered pair of distinct
users once per challenge slot and use a single one-user OW participant. -/
theorem laterOther_OW (P : Base PK SK C M R) (total : probFailure P.keygen = 0) (u cap : ℕ)
    (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool) :
    mean (fun g : M × S → R =>
      (probEvent (diagnose (marked P (fun m s => g (m,s)) u cap A)) (hasReason .laterOther)).toReal) ≤
      ((cap*u*(u-1):ℕ):ℝ) * searchAdvantage (runROM (owPCA (st (K:=K) P) 1 1
        (fun pub => STSecret.withG (pairSolver (S:=S) P pub)))) := by
  rw [← pairSuccess_OW]
  calc
    _ ≤ mean (fun g : M × S → R => ((cap*u*(u-1):ℕ):ℝ) * pairSuccess P (fun m s => g (m,s))) :=
      mean_le _ _ fun g => (laterOther_risk P _ u cap A).trans (avg_risk_pair P total _ u cap)
    _ = _ := by simp only [mean,← Finset.mul_sum,mul_div_assoc]

/-- Specializing corrected Lemma 2 removes the salted OW game. Since the
pair solver makes zero plaintext checks, no correctness term occurs here. -/
theorem laterOther_base (P : Base PK SK C M R) (total : probFailure P.keygen = 0) (u cap : ℕ)
    (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool) (dummy : M) :
    let B := pairSolver (S:=S) P
    mean (fun g : M × S → R =>
      (probEvent (diagnose (marked P (fun m s => g (m,s)) u cap A)) (hasReason .laterOther)).toReal) ≤
      ((cap*u*(u-1):ℕ):ℝ) *
      (indAdvantage (Lemma2.experiment P 1 (Lemma2.winTest P 1 B dummy)) (Lemma2.winTest_total P total 1 B dummy) +
       indAdvantage (Lemma2.experiment P 1 (Lemma2.hitTest P 1 B dummy)) (Lemma2.hitTest_total P total 1 B dummy) +
       2 / Fintype.card M) := by
  let B := pairSolver (S:=S) P
  have h := Lemma2.owPCA_one_challenge (K:=K) P total 1 0 dummy B
    (fun pub => (pairSolver_budget P pub).1) (fun pub => (pairSolver_budget P pub).2.1)
  apply (laterOther_OW P total u cap A).trans
  apply mul_le_mul_of_nonneg_left _ (by positivity)
  simpa only [Nat.add_zero,if_true,add_zero,Nat.reduceAdd,Nat.cast_ofNat] using h


end
end Frodo.Security.UKeySeparation

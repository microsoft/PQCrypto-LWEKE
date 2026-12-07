import SecurityProofs.AppendixC.Lemma4MultiUser
import SecurityProofs.AppendixC.UCandidateConditional
import SecurityProofs.AppendixC.UCandidateLogLaw
import SecurityProofs.AppendixC.UCandidateSolverLaw
import SecurityProofs.AppendixC.UCandidateAverage
import SecurityProofs.AppendixC.UEmbedBudget

/-! A classical reduction for the complete, adaptively scheduled Figures 7–8
game. One single-user search participant recovers public candidates; the other
accounts for post-challenge decapsulation under a different key. -/
namespace Frodo.Security.Lemma4Reduction
open Games OracleSpec OracleComp UChallengeGame UKeySeparation UCCAAverage UCandidateAverage
open DeferredSampling USimulation Lemma4MultiUser UMultiTouch
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false

variable {PK SK C M S R K : Type}
  [Fintype PK] [Fintype SK] [Fintype C] [Fintype M] [Fintype S] [Fintype R] [Fintype K]
  [DecidableEq C] [DecidableEq M] [DecidableEq S] [DecidableEq R]
  [Nonempty M] [Nonempty S] [Nonempty R] [Nonempty K] [SelectableType R] [SelectableType K]
  [∀ j, SelectableType ((STU.Oracles M S C R K).range j)]

abbrev Attack (u : ℕ) (PK M S C R K : Type) := (Fin u → PK) → OracleComp (Source u M S C R K) Bool

def targetMass (P : STU.Base PK SK C M R) (g : M × S → R) (cap : ℕ) (A : Attack u PK M S C R K) (j : Fin u) :=
  mean (fun F => (probEvent (UCandidateLog.logged P g F u cap A) (UCandidateLog.found j)).toReal)

theorem public_le_target_sum (P : STU.Base PK SK C M R) (u cap : ℕ) (A : Attack u PK M S C R K) :
    publicOverlap P u cap A ≤ mean (fun g => ∑ j, targetMass P g cap A j) := by
  apply mean_le; intro g
  exact (UCandidateLog.public_le_log_targets P g u cap A).trans_eq (mean_sum _)

/-- A fixed target's public-hash overlap probability in the completed game.
The guessed transcript entry costs qF in extraction. The fallback charge is
additive and only counts known-address reads. -/
theorem target_bound {qF : ℕ} [NeZero qF] (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (g : M × S → R) (j : Fin u) (cap qD : ℕ) (dummy : M) (A : Attack u PK M S C R K)
    (hf : ∀ pub, Within UQueryExtraction.fCost (A pub) qF) (hd : ∀ pub, Within UQueryExtraction.dCost (A pub) qD) :
    targetMass P g cap A j ≤ (qF:ℝ) * atUser (q:=qF) P g j cap dummy A + ((qF+qD:ℕ):ℝ)/Fintype.card M := by
  unfold targetMass atUser fixedMass
  rw [UKeyEmbed.logged_average P total,UCandidateSolverLaw.fixed_target]
  let err := ((qF+qD:ℕ):ℝ)/Fintype.card M
  let rowKeys := STEventTrace.keys (keyDraw P) u
  have localTotal : probFailure rowKeys = 0 := UTwoKeys.keys_total _ (keyDraw_total P total) _
  let a := fun x ks => UCandidateConditional.original P g cap j x ks A
  let w := fun x ks => UCandidateConditional.success P g cap j x ks dummy A qF
  change expect P.keygen (fun x => expect rowKeys (a x)) ≤ (qF:ℝ)*expect P.keygen (fun x => expect rowKeys (w x)) + err
  rw [← expect_affine P.keygen total]
  apply expect_le; intro x
  rw [← expect_affine rowKeys localTotal]
  apply expect_le; intro ks
  exact UCandidateConditional.point_lottery P g cap j x ks dummy A qF qD (hf _) (hd _)

def ow (P : STU.Base PK SK C M R) (c : ℕ) (B : Lemma2.Attacker 1 PK M S C R) : ℝ :=
  searchAdvantage (runROM (owPCA (STU.st (K:=K) P) 1 c (fun pub => STSecret.withG (B pub))))

theorem public_to_ow {u qF : ℕ} [NeZero u] [NeZero qF] (P : STU.Base PK SK C M R)
    (total : probFailure P.keygen = 0) (cap qD : ℕ) (dummy : M) (A : Attack u PK M S C R K)
    (hf : ∀ pub, Within UQueryExtraction.fCost (A pub) qF) (hd : ∀ pub, Within UQueryExtraction.dCost (A pub) qD) :
    publicOverlap P u cap A ≤ (u:ℝ)*qF*ow (K:=K) P cap (UEmbedSolver.solver (q:=qF) P cap dummy A) +
      (u:ℝ)*(((qF+qD:ℕ):ℝ)/Fintype.card M) := by
  let w := fun g j => atUser (q:=qF) P g j cap dummy A
  let err := ((qF+qD:ℕ):ℝ)/Fintype.card M
  apply (public_le_target_sum P u cap A).trans
  calc
    _ ≤ mean (fun g => (qF:ℝ)*(∑ j, w g j) + u*err) := by
      apply mean_le; intro g
      apply (Finset.sum_le_sum (fun j _ => target_bound P total g j cap qD dummy A hf hd)).trans_eq
      simp [w,err,Finset.sum_add_distrib,Finset.mul_sum]
    _ = _ := by
      rw [mean_affine]
      change (qF:ℝ)*(mean (fun g => ∑ j, atUser (q:=qF) P g j cap dummy A)) + _ = _
      rw [mean_targets]
      unfold ow
      ring

/-- The literal Figure 4 normalized CCA game with public G and F and a
per-user challenge blacklist. The two OW games have one external user. -/
theorem to_owPCA {u qF : ℕ} [NeZero u] [NeZero qF] (P : STU.Base PK SK C M R)
    (total : probFailure P.keygen = 0) (cap qD : ℕ) (dummy : M) (A : Attack u PK M S C R K)
    (hf : ∀ pub, Within UQueryExtraction.fCost (A pub) qF) (hd : ∀ pub, Within UQueryExtraction.dCost (A pub) qD)
    (ok : probFailure (runROM (indCCA (STU.u (STU.st P)) u cap A)) = 0) :
    indAdvantage (runROM (indCCA (STU.u (STU.st P)) u cap A)) ok ≤
      (u:ℝ)*qF*ow (K:=K) P cap (UEmbedSolver.solver (q:=qF) P cap dummy A) +
      (u:ℝ)*(((qF+qD:ℕ):ℝ)/Fintype.card M) +
      ((cap*u*(u-1):ℕ):ℝ)*ow (K:=K) P 1 (pairSolver (S:=S) P) +
      guessingTerm u cap qD (Fintype.card M) (Fintype.card S) := by
  apply (indCCA_to_public_and_OW P total u cap qD A hd ok).trans
  exact add_le_add_left (add_le_add_left (public_to_ow P total cap qD dummy A hf hd) _) _

/-- Abbreviation for the corrected Lemma 2 bound evaluated on the two
explicit ordinary base-IND adversaries it constructs for B. -/
def base (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (c g p t : ℕ) (dummy : M) (B : Lemma2.Attacker 1 PK M S C R) :=
  Lemma2.correctedBound 1 c g p t (Fintype.card M) (Fintype.card S) (STSecret.oneKeyFailure P total).toReal
    (indAdvantage (Lemma2.experiment P c (Lemma2.winTest P c B dummy)) (Lemma2.winTest_total P total c B dummy))
    (indAdvantage (Lemma2.experiment P c (Lemma2.hitTest P c B dummy)) (Lemma2.hitTest_total P total c B dummy))

theorem to_base_IND {u qF : ℕ} [NeZero u] [NeZero qF] (P : STU.Base PK SK C M R)
    (total : probFailure P.keygen = 0) (cap qD qG t : ℕ) (dummy : M) (A : Attack u PK M S C R K)
    (hf : ∀ pub, Within UQueryExtraction.fCost (A pub) qF) (hd : ∀ pub, Within UQueryExtraction.dCost (A pub) qD)
    (hg : ∀ pub, Within UQueryExtraction.gCost (A pub) qG)
    (ok : probFailure (runROM (indCCA (STU.u (STU.st P)) u cap A)) = 0) :
    indAdvantage (runROM (indCCA (STU.u (STU.st P)) u cap A)) ok ≤
      (u:ℝ)*qF*base P total cap (qG+qD+(u-1)*cap) (qF+qD) t dummy (UEmbedSolver.solver (q:=qF) P cap dummy A) +
      (u:ℝ)*(((qF+qD:ℕ):ℝ)/Fintype.card M) +
      ((cap*u*(u-1):ℕ):ℝ)*base P total 1 1 0 1 dummy (pairSolver (S:=S) P) +
      guessingTerm u cap qD (Fintype.card M) (Fintype.card S) := by
  apply (to_owPCA P total cap qD dummy A hf hd ok).trans
  apply add_le_add_left
  apply add_le_add
  · apply add_le_add_left
    apply mul_le_mul_of_nonneg_left _ (by positivity)
    exact Lemma2.owPCA_le (K:=K) P total 1 cap _ _ t dummy _
      (fun pub => UEmbedSolver.solver_g_budget (q:=qF) P cap dummy A pub qG qD hg hd)
      (fun pub => UEmbedSolver.solver_p_budget (q:=qF) P cap dummy A pub qD hf hd)
  · apply mul_le_mul_of_nonneg_left _ (by positivity)
    exact Lemma2.owPCA_le (K:=K) P total 1 1 1 0 1 dummy _
      (fun pub => (pairSolver_budget P pub).1) (fun pub => (pairSolver_budget P pub).2.1)

/-- With zero users all source terms vanish, even with public hash access. -/
theorem zero_users (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0) (cap qD : ℕ)
    (A : Attack 0 PK M S C R K) (hd : ∀ pub, Within UQueryExtraction.dCost (A pub) qD)
    (ok : probFailure (runROM (indCCA (STU.u (STU.st P)) 0 cap A)) = 0) :
    indAdvantage (runROM (indCCA (STU.u (STU.st P)) 0 cap A)) ok = 0 := by
  apply le_antisymm _ (by simp only [Games.indAdvantage_eq]; positivity)
  have no := public_le_target_sum P 0 cap A
  simp only [Fin.sum_univ_zero,mean_const] at no
  have h := indCCA_to_public_and_OW P total 0 cap qD A hd ok
  simpa [guessingTerm] using h.trans (add_le_add_left (add_le_add_left no _) _)

end
end Frodo.Security.Lemma4Reduction

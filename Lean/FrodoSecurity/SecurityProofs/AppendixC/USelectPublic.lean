import SecurityProofs.AppendixC.USelectConditional
import SecurityProofs.AppendixC.USelectSolver
import SecurityProofs.AppendixC.UCandidateSelectRisk
import SecurityProofs.AppendixC.Lemma4Reduction

/-! Quantitative bound on the public-hash component of the full multiuser
experiment, using a single target-user selector. -/
namespace Frodo.Security.USelectConditional
open Games OracleSpec OracleComp UChallengeGame UKeySeparation UCCAAverage UCandidateAverage
open DeferredSampling USimulation UCandidateConditional
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {PK SK C M S R K : Type}
  [Fintype PK] [Fintype SK] [Fintype C] [Fintype M] [Fintype S] [Fintype R] [Fintype K]
  [DecidableEq C] [DecidableEq M] [DecidableEq S] [DecidableEq R]
  [Nonempty M] [Nonempty S] [Nonempty R] [Nonempty K] [SelectableType R] [SelectableType K]
  [∀ j, SelectableType ((STU.Oracles M S C R K).range j)]

/-- The selector's conditional transcript score is exactly its Figure 6
execution at the specified target user and G table. -/
theorem actual_score (P : STU.Base PK SK C M R) (g : M × S → R) (cap : ℕ) (j : Fin u)
    (dummy : M) (A : Attack u PK M S C R K) :
    keyScore P g cap j dummy A = USelectSolver.atUser P g j cap dummy A := by
  unfold USelectSolver.atUser
  rw [USelectSolver.fixed_target]
  apply congrArg (expect P.keygen); funext x
  apply congrArg (expect (STEventTrace.keys (keyDraw P) u)); funext ks
  apply congrArg mean; funext T
  have h := test_event (UCandidateRows.rows (dec P g x) T (machine P g cap j x ks dummy A))
    (UCandidateSelect.recovered dummy (dec P g x) j)
  exact (congrArg ENNReal.toReal h).symm

/-- A whole target row can be selected, irrespective of the position of the
successful F read. The decryption error term covers all challenges to that
one user. -/
theorem target_observation (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (cap : ℕ) (j : Fin u) (dummy : M) (A : Attack u PK M S C R K) (qF qD : ℕ)
    (hf : ∀ pub, Within UQueryExtraction.fCost (A pub) qF)
    (hd : ∀ pub, Within UQueryExtraction.dCost (A pub) qD) :
    mean (fun g => Lemma4Reduction.targetMass P g cap A j) ≤
      mean (fun g => USelectSolver.atUser P g j cap dummy A) +
        ((UCandidateMachine.knownLimit u qF qD:ℝ)/Fintype.card M +
          (cap:ℝ)*(STSecret.oneKeyFailure P total).toReal) := by
  let err := (UCandidateMachine.knownLimit u qF qD:ℝ)/Fintype.card M
  let fail := (cap:ℝ)*(STSecret.oneKeyFailure P total).toReal
  let w := fun g => USelectSolver.atUser P g j cap dummy A
  have h := UCandidateSelect.target_found_bound P total u cap A dummy j
  apply h.trans
  calc
    _ ≤ mean (fun g => w g+err) + fail := by
      apply add_le_add_left
      apply mean_le; intro g
      have f := fixed_bound P total g cap j dummy A qF qD hf hd
      rw [actual_score] at f
      exact f
    _ = _ := by
      rw [UCCAAverage.mean_add,mean_const,add_assoc]

/-- Full public-overlap bound for the actual adaptive oracle experiment. The
OW coefficient is the number of users. Hash and decapsulation query budgets
enter the probability of guessing the target fallback. -/
theorem public_to_ow {u : ℕ} [NeZero u] (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (cap qF qD : ℕ) (dummy : M) (A : Attack u PK M S C R K)
    (hf : ∀ pub, Within UQueryExtraction.fCost (A pub) qF) (hd : ∀ pub, Within UQueryExtraction.dCost (A pub) qD) :
    Lemma4MultiUser.publicOverlap P u cap A ≤
      (u:ℝ)*Lemma4Reduction.ow (K:=K) P cap (USelectSolver.solver P cap dummy A) +
      (u:ℝ)*((UCandidateMachine.knownLimit u qF qD:ℝ)/Fintype.card M + (cap:ℝ)*(STSecret.oneKeyFailure P total).toReal) := by
  let e := (UCandidateMachine.knownLimit u qF qD:ℝ)/Fintype.card M + (cap:ℝ)*(STSecret.oneKeyFailure P total).toReal
  let w := fun (g : M × S → R) (j : Fin u) => USelectSolver.atUser P g j cap dummy A
  apply (Lemma4Reduction.public_le_target_sum P u cap A).trans
  rw [mean_sum]
  calc
    _ ≤ ∑ j, (mean (fun g => w g j) + e) := Finset.sum_le_sum fun j _ => target_observation P total cap j dummy A qF qD hf hd
    _ = mean (fun g => ∑ j, w g j) + (u:ℝ)*e := by rw [mean_sum]; simp [Finset.sum_add_distrib]
    _ = _ := by rw [show mean (fun g => ∑ j, w g j) = _ from USelectSolver.mean_targets P cap dummy A]; rfl

end
end Frodo.Security.USelectConditional

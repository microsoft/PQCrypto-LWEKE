import SecurityProofs.AppendixC.UMultiTouchNoHash
import SecurityProofs.AppendixC.UKeyPairOW
import SecurityProofs.AppendixC.UIncorrectAverage

/-! The multi-user final-hash game. Charge decapsulation overlaps to a
fresh challenge guess or to the explicit cross-user one-challenge solver.
With no public final-hash queries the bound reduces to ordinary base IND. -/
namespace Frodo.Security.Lemma4MultiUser
open OracleSpec OracleComp Games DeferredSampling UChallengeGame UMultiTouch UKeySeparation
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false

variable {PK SK C M S R K : Type}
  [Fintype PK] [Fintype SK] [Fintype C] [Fintype M] [Fintype S] [Fintype R] [Fintype K]
  [DecidableEq C] [DecidableEq M] [DecidableEq S] [DecidableEq R]
  [Nonempty M] [Nonempty S] [Nonempty R] [Nonempty K] [SelectableType R] [SelectableType K]
  [∀ j, SelectableType ((STU.Oracles M S C R K).range j)]

/-- Probability of the first overlap coming from a public final-hash read.
The two alternatives record whether the challenge decrypted correctly. -/
def publicOverlap (P : STU.Base PK SK C M R) (u cap : ℕ)
    (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool) : ℝ :=
  mean (fun g : M × S → R =>
    let e := event P (fun m s => g (m,s)) u cap A
    e .candidate + e .incorrect)

/-- Earlier decapsulations and repeated honest inputs in N = u*cap slots. -/
def guessingTerm (u cap qD messages salts : ℕ) : ℝ :=
  (((u*cap:ℕ):ℝ)*qD + (u*cap).choose 2) / ((messages:ℝ)*salts)

/-- With unrestricted public final-hash access, the only remaining trace
events are the two public-query events. -/
theorem indCCA_to_public_and_OW (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (u cap qD : ℕ) (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool)
    (hD : ∀ pk, USimulation.Within decapCost (A pk) qD)
    (legal : probFailure (runROM (indCCA (STU.u (STU.st P)) u cap A)) = 0) :
    indAdvantage (runROM (indCCA (STU.u (STU.st P)) u cap A)) legal ≤
      publicOverlap P u cap A +
      ((cap*u*(u-1):ℕ):ℝ) * searchAdvantage (runROM (owPCA (STU.st (K:=K) P) 1 1
        (fun pub => STSecret.withG (pairSolver (S:=S) P pub)))) +
      guessingTerm u cap qD (Fintype.card M) (Fintype.card S) := by
  apply (indCCA_three_events P u cap qD A hD legal).trans
  apply add_le_add_left
  let pub := fun g : M × S → R =>
    let e := event P (fun m s => g (m,s)) u cap A
    e .candidate + e .incorrect
  let cross := fun g : M × S → R => event P (fun m s => g (m,s)) u cap A .laterOther
  change mean (fun g => pub g + cross g) ≤ mean pub + _
  have e : mean (fun g => pub g + cross g) = mean pub + mean cross := by
    simp [mean,Finset.sum_add_distrib,add_div]
  rw [e]
  exact add_le_add_right (laterOther_OW P total u cap A) _

/-- For an arbitrary CCA participant, only a public final-hash read accepting
under the challenge user's key remains as a trace event. The correctness
charge is for honest challenges and needs no budget on public queries. -/
theorem indCCA_to_candidate_and_OW (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (u cap qD : ℕ) (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool)
    (hD : ∀ pk, USimulation.Within decapCost (A pk) qD)
    (legal : probFailure (runROM (indCCA (STU.u (STU.st P)) u cap A)) = 0) :
    indAdvantage (runROM (indCCA (STU.u (STU.st P)) u cap A)) legal ≤
      mean (fun g : M × S → R => event P (fun m s => g (m,s)) u cap A .candidate) +
      ((cap*u:ℕ):ℝ) * (STSecret.oneKeyFailure P total).toReal +
      ((cap*u*(u-1):ℕ):ℝ) * searchAdvantage (runROM (owPCA (STU.st (K:=K) P) 1 1
        (fun pub => STSecret.withG (pairSolver (S:=S) P pub)))) +
      guessingTerm u cap qD (Fintype.card M) (Fintype.card S) := by
  apply (indCCA_to_public_and_OW P total u cap qD A hD legal).trans
  apply add_le_add_left; apply add_le_add_left
  unfold publicOverlap
  let e := fun (r : Reason) (g : M × S → R) => event P (fun m s => g (m,s)) u cap A r
  change mean (fun g => e .candidate g + e .incorrect g) ≤ mean (e .candidate) + _
  have split : mean (fun g => e .candidate g + e .incorrect g) =
      mean (e .candidate) + mean (e .incorrect) := by
    simp [mean,Finset.sum_add_distrib,add_div]
  rw [split]
  exact add_le_add_right (UIncorrect.incorrect_le_failure P total u cap A) _

/-- With zero public final-hash calls all remaining terms are numerical or
the success probability of one explicit OW adversary. -/
theorem no_public_hash_to_OW (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (u cap qD : ℕ) (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool)
    (hF : ∀ pk, USimulation.Within UQueryExtraction.fCost (A pk) 0)
    (hD : ∀ pk, USimulation.Within decapCost (A pk) qD)
    (legal : probFailure (runROM (indCCA (STU.u (STU.st P)) u cap A)) = 0) :
    indAdvantage (runROM (indCCA (STU.u (STU.st P)) u cap A)) legal ≤
      ((cap*u*(u-1):ℕ):ℝ) * searchAdvantage (runROM (owPCA (STU.st (K:=K) P) 1 1
        (fun pub => STSecret.withG (pairSolver (S:=S) P pub)))) +
      guessingTerm u cap qD (Fintype.card M) (Fintype.card S) := by
  have absent : publicOverlap P u cap A = 0 := by
    unfold publicOverlap
    calc
      _ = mean (fun _ : M × S → R => (0:ℝ)) := by
        apply congrArg mean; funext g
        obtain ⟨hc,hi⟩ := no_public_events P (fun m s => g (m,s)) u cap A hF
        simp [hc,hi]
      _ = _ := mean_const _
  simpa only [absent,zero_add] using indCCA_to_public_and_OW P total u cap qD A hD legal

/-- Directly in terms of two explicit ordinary one-user, one-challenge
base IND tests. The cross-user solver uses one G query and no plaintext checks. -/
theorem no_public_hash_to_base_IND (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (u cap qD : ℕ) (dummy : M) (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool)
    (hF : ∀ pk, USimulation.Within UQueryExtraction.fCost (A pk) 0)
    (hD : ∀ pk, USimulation.Within decapCost (A pk) qD)
    (legal : probFailure (runROM (indCCA (STU.u (STU.st P)) u cap A)) = 0) :
    let B := pairSolver (S:=S) P
    indAdvantage (runROM (indCCA (STU.u (STU.st P)) u cap A)) legal ≤
      ((cap*u*(u-1):ℕ):ℝ) *
        (indAdvantage (Lemma2.experiment P 1 (Lemma2.winTest P 1 B dummy))
          (Lemma2.winTest_total P total 1 B dummy) +
         indAdvantage (Lemma2.experiment P 1 (Lemma2.hitTest P 1 B dummy))
          (Lemma2.hitTest_total P total 1 B dummy) + 2 / Fintype.card M) +
      guessingTerm u cap qD (Fintype.card M) (Fintype.card S) := by
  apply (no_public_hash_to_OW P total u cap qD A hF hD legal).trans
  apply add_le_add_left
  apply mul_le_mul_of_nonneg_left _ (by positivity)
  have b := Lemma2.owPCA_one_challenge (K:=K) P total 1 0 dummy (pairSolver (S:=S) P)
    (fun pub => (pairSolver_budget P pub).1) (fun pub => (pairSolver_budget P pub).2.1)
  simpa using b

end
end Frodo.Security.Lemma4MultiUser

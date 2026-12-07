import SecurityProofs.AppendixC.USelectPublic
import SecurityProofs.AppendixC.USelectLazyBudget

/-! Appendix C, Lemma 4 for the complete adaptively scheduled Figures 7–8
composition. Both reductions are concrete single-user Figure 6 programs.
The selector reuses its plaintext-check answers to identify a public query
without guessing its index. -/
namespace Frodo.Security.Lemma4
open OracleComp Games UChallengeGame USimulation Lemma4MultiUser Lemma4Reduction UKeySeparation
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {PK SK C M S R K : Type}
  [Fintype PK] [Fintype SK] [Fintype C] [Fintype M] [Fintype S] [Fintype R] [Fintype K]
  [DecidableEq C] [DecidableEq M] [DecidableEq S] [DecidableEq R]
  [Nonempty M] [Nonempty S] [Nonempty R] [Nonempty K] [SelectableType R] [SelectableType K]
  [∀ j, SelectableType ((STU.Oracles M S C R K).range j)]

/-- Normalized IND-CCA advantage, permitting arbitrary ordering, repeated
queries, and all users' decapsulation interfaces. p is the target solver's
known-address budget and N is the global challenge cap. -/
theorem multiuser_to_owPCA {u : ℕ} [NeZero u] (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (cap qF qD : ℕ) (dummy : M) (A : Attack u PK M S C R K)
    (hf : ∀ pub, Within UQueryExtraction.fCost (A pub) qF) (hd : ∀ pub, Within UQueryExtraction.dCost (A pub) qD)
    (ok : probFailure (runROM (indCCA (STU.u (STU.st P)) u cap A)) = 0) :
    let p := UCandidateMachine.knownLimit u qF qD
    let N := u*cap
    indAdvantage (runROM (indCCA (STU.u (STU.st P)) u cap A)) ok ≤
      (u:ℝ)*ow (K:=K) P cap (USelectLazy.solver P cap dummy A) +
      ((cap*u*(u-1):ℕ):ℝ)*ow (K:=K) P 1 (pairSolver (S:=S) P) +
      ((u*p:ℕ):ℝ)/Fintype.card M + (N:ℝ)*(STSecret.oneKeyFailure P total).toReal +
      guessingTerm u cap qD (Fintype.card M) (Fintype.card S) := by
  dsimp only
  have eq : ow (K:=K) P cap (USelectLazy.solver P cap dummy A) = ow (K:=K) P cap (USelectSolver.solver P cap dummy A) := USelectLazy.search_eq P cap dummy A
  rw [eq]
  apply (indCCA_to_public_and_OW P total u cap qD A hd ok).trans
  apply (add_le_add_left (add_le_add_left (USelectConditional.public_to_ow P total cap qF qD dummy A hf hd) _) _).trans_eq
  unfold ow; push_cast; ring

/-- With one user, all decapsulation queries use the target row. Only
explicit F queries require a plaintext check or a fallback-guess charge.
This theorem also permits decapsulation before any challenge. -/
theorem one_user_adaptive (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (cap qF qD : ℕ) (dummy : M) (A : Attack 1 PK M S C R K)
    (hf : ∀ pub, Within UQueryExtraction.fCost (A pub) qF) (hd : ∀ pub, Within UQueryExtraction.dCost (A pub) qD)
    (ok : probFailure (runROM (indCCA (STU.u (STU.st P)) 1 cap A)) = 0) :
    indAdvantage (runROM (indCCA (STU.u (STU.st P)) 1 cap A)) ok ≤
      ow (K:=K) P cap (USelectLazy.solver P cap dummy A) + (qF:ℝ)/Fintype.card M +
      (cap:ℝ)*(STSecret.oneKeyFailure P total).toReal +
      ((cap:ℝ)*qD + cap.choose 2)/((Fintype.card M:ℝ)*Fintype.card S) := by
  simpa [UCandidateMachine.knownLimit,guessingTerm] using multiuser_to_owPCA P total cap qF qD dummy A hf hd ok

/-- Full reduction to ordinary IND-CPA. The base function expands to
two explicit IND games and the corrected parameterized Lemma 2 error.
Taking t=1 for the cross-user solver gives a 2/|M| guessing term. -/
theorem multiuser_to_base_IND {u : ℕ} [NeZero u] (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (cap qF qD qG t : ℕ) (dummy : M) (A : Attack u PK M S C R K)
    (hf : ∀ pub, Within UQueryExtraction.fCost (A pub) qF) (hd : ∀ pub, Within UQueryExtraction.dCost (A pub) qD)
    (hg : ∀ pub, Within UQueryExtraction.gCost (A pub) qG)
    (ok : probFailure (runROM (indCCA (STU.u (STU.st P)) u cap A)) = 0) :
    let p := UCandidateMachine.knownLimit u qF qD
    let g := qG + (if u = 1 then 0 else qD) + (u-1)*cap
    let N := u*cap
    indAdvantage (runROM (indCCA (STU.u (STU.st P)) u cap A)) ok ≤
      (u:ℝ)*base P total cap g p t dummy (USelectLazy.solver P cap dummy A) +
      ((cap*u*(u-1):ℕ):ℝ)*base P total 1 1 0 1 dummy (pairSolver (S:=S) P) +
      ((u*p:ℕ):ℝ)/Fintype.card M + (N:ℝ)*(STSecret.oneKeyFailure P total).toReal +
      guessingTerm u cap qD (Fintype.card M) (Fintype.card S) := by
  dsimp only
  apply (multiuser_to_owPCA P total cap qF qD dummy A hf hd ok).trans
  apply add_le_add_left; apply add_le_add_left; apply add_le_add_left; apply add_le_add
  · apply mul_le_mul_of_nonneg_left _ (by positivity)
    exact Lemma2.owPCA_le (K:=K) P total 1 cap _ _ t dummy _
      (fun pub => USelectLazy.solver_g_budget P cap dummy A pub qG qD hg hd)
      (fun pub => USelectLazy.solver_p_budget P cap dummy A pub qF qD hf hd)
  · apply mul_le_mul_of_nonneg_left _ (by positivity)
    exact Lemma2.owPCA_le (K:=K) P total 1 1 1 0 1 dummy _
      (fun pub => (pairSolver_budget P pub).1) (fun pub => (pairSolver_budget P pub).2.1)

/-- The one-user, one-challenge game still admits arbitrary access to both
public oracles and to decapsulation before the challenge. -/
theorem one_challenge_adaptive_to_base (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (qF qD qG : ℕ) (dummy : M) (A : Attack 1 PK M S C R K)
    (hf : ∀ pub, Within UQueryExtraction.fCost (A pub) qF) (hd : ∀ pub, Within UQueryExtraction.dCost (A pub) qD)
    (hg : ∀ pub, Within UQueryExtraction.gCost (A pub) qG)
    (ok : probFailure (runROM (indCCA (STU.u (STU.st P)) 1 1 A)) = 0) :
    let B := USelectLazy.solver P 1 dummy A
    let w := indAdvantage (Lemma2.experiment P 1 (Lemma2.winTest P 1 B dummy)) (Lemma2.winTest_total P total 1 B dummy)
    let h := indAdvantage (Lemma2.experiment P 1 (Lemma2.hitTest P 1 B dummy)) (Lemma2.hitTest_total P total 1 B dummy)
    let δ := (STSecret.oneKeyFailure P total).toReal
    indAdvantage (runROM (indCCA (STU.u (STU.st P)) 1 1 A)) ok ≤
      w + h + ((1+qG+2*qF:ℕ):ℝ)/Fintype.card M +
      (1 + if qF=0 then 0 else ((qG+qF+1:ℕ):ℝ))*δ +
      (qD:ℝ)/((Fintype.card M:ℝ)*Fintype.card S) := by
  dsimp only
  apply (multiuser_to_base_IND P total 1 qF qD qG 1 dummy A hf hd hg ok).trans_eq
  simp only [UCandidateMachine.knownLimit,if_true,Nat.add_zero,Nat.sub_self,Nat.mul_zero,Nat.zero_mul,
    Nat.cast_zero,zero_mul,Nat.cast_one,one_mul,add_zero,Nat.one_mul,Nat.mul_one,
    base,Lemma2.correctedBound_one_challenge,guessingTerm,Nat.choose_eq_zero_of_lt (by decide : 1 < 2)]
  by_cases e : qF=0 <;> simp only [e,if_true,if_false,Nat.cast_add,Nat.cast_mul,Nat.cast_ofNat,Nat.cast_one] <;> ring

/-- A zero challenge cap removes every public matching event as well as the
cross-user and collision terms. The participant may use both public tables
and all users' decapsulation services. -/
theorem zero_challenge_cap (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (u qD : ℕ) (A : Attack u PK M S C R K) (hd : ∀ pub, Within UQueryExtraction.dCost (A pub) qD)
    (ok : probFailure (runROM (indCCA (STU.u (STU.st P)) u 0 A)) = 0) :
    indAdvantage (runROM (indCCA (STU.u (STU.st P)) u 0 A)) ok = 0 := by
  have empty (j : Fin u) (out : UCandidateLog.Output u 0 M C S) : ¬ UCandidateLog.found j out := by
    rintro ⟨a,_,memA⟩
    have e : out.2.entries j = [] := List.length_eq_zero_iff.mp (Nat.eq_zero_of_le_zero (out.2.bounded j))
    simp [e] at memA
  have z (g : M × S → R) (j : Fin u) : targetMass P g 0 A j = 0 := by
    simp [targetMass,probEvent_eq_tsum_ite,empty]
  have no := public_le_target_sum P u 0 A
  simp only [z,Finset.sum_const_zero,DeferredSampling.mean_const] at no
  have bound := indCCA_to_public_and_OW P total u 0 qD A hd ok
  apply le_antisymm _ (by simp only [Games.indAdvantage_eq]; positivity)
  simpa [guessingTerm] using bound.trans (add_le_add_left (add_le_add_left no _) _)

end
end Frodo.Security.Lemma4

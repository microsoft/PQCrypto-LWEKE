import SecurityProofs.GHS.Theorem8
import SecurityProofs.GHS.PointSolver
import SecurityProofs.GHS.BaseIND

/-! Point-query formulations of the classical GHS Theorem 8 reduction.
The input and output games expose ordinary ciphertexts and accept public
oracle addresses with any key. The second result gives explicit worst-case
point-query costs for each of the two component solvers. -/

namespace Frodo.Security.GHS.Theorem8
open Games OracleComp USimulation Lemma4MultiUser UKeySeparation
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 1600000

variable {PK SK C M S R K : Type} {u : ℕ} [NeZero u]
  [Fintype PK] [Fintype SK] [Fintype C] [Fintype M] [Fintype S] [Fintype R] [Fintype K]
  [DecidableEq PK] [DecidableEq C] [DecidableEq M] [DecidableEq S] [DecidableEq R]
  [Nonempty PK] [Nonempty M] [Nonempty S] [Nonempty R] [Nonempty K]
  [SelectableType K] [SelectableType R]
  [∀ j, SelectableType ((STU.Oracles (PK × M) S C R K).range j)]

local instance rowSampler : SelectableType (PK → R) := STChallenge.finiteSampler _

local instance rowOracles (j : Unit ⊕ Unit) :
    SelectableType ((STU.Oracles M S (PK × C) (PK → R) K).range j) := by
  rcases j with ⟨⟩|⟨⟩
  · exact inferInstanceAs (SelectableType (PK → R))
  · exact inferInstanceAs (SelectableType K)

private theorem point_score (P : STU.Base PK SK C M R) (cap : ℕ)
    (B : Theorem7.RowAttack u PK M S C R) :
    searchAdvantage (runROM (owPCA (STU.st (K:=K) (tagged P)) u cap
      (fun pk => STSecret.withG (B pk)))) =
    searchAdvantage (runROM (owPCA (Theorem7.st P) u cap (Theorem7.pointSolver B))) :=
  (STSecret.game_secret (K:=K) (tagged P) u cap B).trans (Theorem7.pointSolver_ow P cap B)

/-- A single OW-PCA solver in the public-key-addressed game, with the
same user count and per-user challenge cap as the IND-CCA attacker. -/
theorem exists_point_owPCA (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (cap qH qD qG : ℕ) (hc : 0 < cap) (dummy : M) (A : Attack u PK M S C R K)
    (hf : ∀ pub, Within UQueryExtraction.fCost (A pub) qH)
    (hd : ∀ pub, Within UQueryExtraction.dCost (A pub) qD)
    (hg : ∀ pub, Within UQueryExtraction.gCost (A pub) qG)
    (ok : probFailure (runROM (indCCA (kem P) u cap A)) = 0) :
    let p := UCandidateMachine.knownLimit u qH qD
    let g := qG + (if u = 1 then 0 else qD) + (u-1)*cap
    let N := u * cap
    ∃ B : Theorem7.Attack u PK M S C R,
      (∀ pub, Within pcoCost (B pub) p) ∧
      (∀ pub, Within STEventTrace.hashCost (B pub) (u * max g 1)) ∧
      2 * advantage (runROM (indCCA (kem P) u cap A)) ok ≤
        ((u + cap*u*(u-1) : ℕ) : ℝ) * searchAdvantage (runROM (owPCA (Theorem7.st P) u cap B)) +
        ((u*p : ℕ) : ℝ) / Fintype.card M + (N : ℝ) * (STSecret.oneKeyFailure P total).toReal +
        guessingTerm u cap qD (Fintype.card M) (Fintype.card S) := by
  obtain ⟨B,checks,reads,score⟩ := exists_multiuser_owPCA P total cap qH qD qG hc dummy A hf hd hg ok
  refine ⟨Theorem7.pointSolver B, fun pub => Theorem7.pointSolver_pco B pub _ (checks pub),
    fun pub => Theorem7.pointSolver_g B pub _ (reads pub), ?_⟩
  rw [point_score (K:=K) P cap B, failure_tagged] at score
  rw [twice_advantage]
  exact score

/-- The selector and the cross-user solver separately. Both solvers access
only the target key through the public G oracle. A single private table
supplies all other coordinates. The selector receives a cap-challenge single-user game,
the cross-user solver a single challenge. -/
theorem point_owPCA_budgets (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (cap qH qD qG : ℕ) (dummy : M) (A : Attack u PK M S C R K)
    (hf : ∀ pub, Within UQueryExtraction.fCost (A pub) qH)
    (hd : ∀ pub, Within UQueryExtraction.dCost (A pub) qD)
    (hg : ∀ pub, Within UQueryExtraction.gCost (A pub) qG)
    (ok : probFailure (runROM (indCCA (kem P) u cap A)) = 0) :
    let p := UCandidateMachine.knownLimit u qH qD
    let g := qG + (if u = 1 then 0 else qD) + (u-1)*cap
    let N := u * cap
    let B := Theorem7.pointSolver (USelectLazy.solver (tagged P) cap dummy (encode A))
    let D := Theorem7.pointSolver (pairSolver (S:=S) (tagged P))
    (∀ pub, Within pcoCost (B pub) p) ∧
    (∀ pub, Within STEventTrace.hashCost (B pub) g) ∧
    (∀ pub, Within pcoCost (D pub) 0) ∧
    (∀ pub, Within STEventTrace.hashCost (D pub) 1) ∧
    2 * advantage (runROM (indCCA (kem P) u cap A)) ok ≤
      (u:ℝ)*searchAdvantage (runROM (owPCA (Theorem7.st P) 1 cap B)) +
      ((cap*u*(u-1):ℕ):ℝ)*searchAdvantage (runROM (owPCA (Theorem7.st P) 1 1 D)) +
      ((u*p:ℕ):ℝ)/Fintype.card M + (N:ℝ)*(STSecret.oneKeyFailure P total).toReal +
      guessingTerm u cap qD (Fintype.card M) (Fintype.card S) := by
  have hf' := fun pk => encode_budget pk _ _ _ (hf pk)
  have hd' := fun pk => encode_budget pk _ _ _ (hd pk)
  have hg' := fun pk => encode_budget pk _ _ _ (hg pk)
  refine ⟨fun pub => ?_, fun pub => ?_, fun pub => ?_, fun pub => ?_, ?_⟩
  · exact Theorem7.pointSolver_pco _ pub _
      (USelectLazy.solver_p_budget (tagged P) cap dummy (encode A) pub qH qD hf' hd')
  · simpa only [Nat.one_mul] using Theorem7.pointSolver_g _ pub _
      (USelectLazy.solver_g_budget (tagged P) cap dummy (encode A) pub qG qD hg' hd')
  · exact Theorem7.pointSolver_pco _ pub _ (pairSolver_budget (S:=S) (tagged P) pub).2.1
  · simpa only [Nat.one_mul] using
      Theorem7.pointSolver_g _ pub 1 (pairSolver_budget (S:=S) (tagged P) pub).1
  · obtain ⟨legal,eq⟩ := transfer P A cap ok
    have score := Lemma4.multiuser_to_owPCA (tagged P) total cap qH qD dummy (encode A) hf' hd' legal
    dsimp only [Lemma4Reduction.ow] at score
    rw [point_score (K:=K) P cap, point_score (K:=K) P 1, failure_tagged] at score
    rw [twice_advantage]
    exact eq.trans_le score

/-- For one user and one challenge, the bound in the paper follows
when the earlier-decapsulation term fits the remaining guessing budget.
Here qG and qH count direct queries to the two public functions. -/
theorem one_challenge (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (qH qD qG : ℕ) (dummy : M) (A : Attack 1 PK M S C R K)
    (hf : ∀ pub, Within UQueryExtraction.fCost (A pub) qH)
    (hd : ∀ pub, Within UQueryExtraction.dCost (A pub) qD)
    (hg : ∀ pub, Within UQueryExtraction.gCost (A pub) qG)
    (ok : probFailure (runROM (indCCA (kem P) 1 1 A)) = 0)
    (budget : qD ≤ (2*qG + qH) * Fintype.card S) :
    ∃ B : Theorem7.Attack 1 PK M S C R,
      (∀ pub, Within pcoCost (B pub) qH) ∧
      (∀ pub, Within STEventTrace.hashCost (B pub) qG) ∧
      advantage (runROM (indCCA (kem P) 1 1 A)) ok ≤
        ((qG + qH : ℕ) : ℝ) / Fintype.card M +
        searchAdvantage (runROM (owPCA (Theorem7.st P) 1 1 B)) +
        (STSecret.oneKeyFailure P total).toReal := by
  let B := Theorem7.pointSolver (USelectLazy.solver (tagged P) 1 dummy (encode A))
  obtain ⟨hp,hr,_,_,h⟩ := point_owPCA_budgets P total 1 qH qD qG dummy A hf hd hg ok
  refine ⟨B,?_,?_,?_⟩
  · simpa only [UCandidateMachine.knownLimit, ite_true, Nat.add_zero] using hp
  · simpa only [ite_true, Nat.sub_self, Nat.zero_mul, Nat.add_zero] using hr
  · have hs : (0 : ℝ) < Fintype.card S := by exact_mod_cast Fintype.card_pos
    have hm : (0 : ℝ) < Fintype.card M := by exact_mod_cast Fintype.card_pos
    have hit : (qD : ℝ) / ((Fintype.card M : ℝ) * Fintype.card S) ≤
        ((2*qG + qH : ℕ) : ℝ) / Fintype.card M := by
      rw [div_mul_eq_div_div, div_le_iff₀ hs, div_mul_eq_mul_div, div_le_div_iff_of_pos_right hm]
      exact_mod_cast budget
    simp only [UCandidateMachine.knownLimit, ite_true, guessingTerm,
      Nat.sub_self, Nat.choose_eq_zero_of_lt (by decide : 1 < 2),
      Nat.cast_one, Nat.cast_zero, one_mul, zero_mul, add_zero] at h
    have ow : 0 ≤ searchAdvantage (runROM (owPCA (Theorem7.st P) 1 1 B)) := ENNReal.toReal_nonneg
    unfold B at ow ⊢
    push_cast at hit ⊢
    simp only [div_eq_mul_inv] at h hit ⊢
    linarith [ENNReal.toReal_nonneg (a:=STSecret.oneKeyFailure P total)]

end
end Frodo.Security.GHS.Theorem8

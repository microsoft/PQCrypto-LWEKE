import SecurityProofs.AppendixC.Lemma2Corrected

/-! Multi-user Lemma 2 with the coefficients of the published inequality.
At salt multiplicity threshold five, each oracle query contributes at most
five message guesses. The sixth guess allowance can cover repeated hidden
(message,salt) pairs. Only the sixfold salt occupancy then needs a tail bound. -/
namespace Frodo.Security.Lemma2
open Games OracleSpec OracleComp STCoinReplace USimulation
open scoped Classical
noncomputable section

variable {PK SK C M S R K : Type}
  [Fintype PK] [Fintype SK] [Fintype C] [Fintype M] [Fintype S] [Fintype R] [Fintype K]
  [DecidableEq C] [DecidableEq M] [DecidableEq S] [DecidableEq R]
  [Nonempty M] [Nonempty S] [Nonempty R] [Nonempty K] [SelectableType R] [SelectableType K]
  [∀ j, SelectableType ((STU.Oracles M S C R K).range j)]

/-- Threshold six preserves the printed guessing coefficient for arbitrary
user counts and salt spaces, at the cost of an explicit collision allowance. -/
theorem exists_paper_bound_unrestricted (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (u cap qG qP : ℕ) (dummy : M) (A : Attacker u PK M S C R)
    (hg : ∀ pk, Within STEventTrace.hashCost (A pk) qG)
    (hp : ∀ pk, Within USimulation.pcoCost (A pk) qP) :
    let N := u*cap
    let ε := (N.choose 7 : ℝ) / (Fintype.card S : ℝ)^6 +
             (N.choose 2 : ℝ) / ((Fintype.card M : ℝ)*Fintype.card S)
    ∃ (B : BaseTest u PK M C) (legal : probFailure (experiment P cap B) = 0),
      searchAdvantage (runROM (Games.owPCA (STU.st (K:=K) P) u cap (fun pk => STSecret.withG (A pk)))) ≤
        (if qP = 0 then 0 else ((qG + qP + N : ℕ) : ℝ) * u * (STSecret.oneKeyFailure P total).toReal) +
        6 * ((qG + qP : ℕ) : ℝ) / Fintype.card M + ε + (cap : ℝ) / Fintype.card M +
        2 * indAdvantage (experiment P cap B) legal := by
  obtain ⟨B, legal, bound⟩ := exists_base_adversary (K:=K) P total u cap qG qP 6 dummy A hg hp
  refine ⟨B, legal, bound.trans_eq ?_⟩
  unfold correctedBound
  norm_num only [Nat.reduceAdd, Nat.cast_ofNat]
  ring

/-- Generic sufficient conditions for the printed guessing coefficient and an
exceptional probability ε. Q is a combined query cap. The correctness term
continues to use the actual stated caps qG and qP. -/
theorem exists_paper_bound (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (u cap qG qP Q : ℕ) (ε : ℝ) (dummy : M) (A : Attacker u PK M S C R)
    (hg : ∀ pk, Within STEventTrace.hashCost (A pk) qG)
    (hp : ∀ pk, Within USimulation.pcoCost (A pk) qP) (hq : qG + qP ≤ Q)
    (pairs : (u*cap).choose 2 ≤ Q * Fintype.card S)
    (six : ((u*cap).choose 6 : ℝ) / (Fintype.card S : ℝ)^5 ≤ ε) :
    ∃ (B : BaseTest u PK M C) (legal : probFailure (experiment P cap B) = 0),
      searchAdvantage (runROM (Games.owPCA (STU.st (K:=K) P) u cap (fun pk => STSecret.withG (A pk)))) ≤
        (if qP = 0 then 0 else ((qG + qP + u*cap : ℕ) : ℝ) * u * (STSecret.oneKeyFailure P total).toReal) +
        6 * (Q : ℝ) / Fintype.card M + ε + (cap : ℝ) / Fintype.card M +
        2 * indAdvantage (experiment P cap B) legal := by
  obtain ⟨B, legal, bound⟩ := exists_base_adversary (K:=K) P total u cap qG qP 5 dummy A hg hp
  refine ⟨B, legal, bound.trans ?_⟩
  have hs : 0 < (Fintype.card S : ℝ) := by exact_mod_cast Fintype.card_pos
  have hm : 0 < (Fintype.card M : ℝ) := by exact_mod_cast Fintype.card_pos
  have pairs' : ((u*cap).choose 2 : ℝ) ≤ (Q : ℝ) * Fintype.card S := by exact_mod_cast pairs
  have pairTerm : ((u*cap).choose 2 : ℝ) / ((Fintype.card M : ℝ)*Fintype.card S) ≤
      (Q : ℝ) / Fintype.card M := by
    rw [div_le_div_iff₀ (mul_pos hm hs) hm]
    calc
      _ ≤ ((Q : ℝ) * Fintype.card S) * Fintype.card M := mul_le_mul_of_nonneg_right pairs' hm.le
      _ = _ := by ring
  have queryTerm : ((qG+qP : ℕ) : ℝ)*5 / Fintype.card M ≤ (Q : ℝ)*5 / Fintype.card M := by
    gcongr
  unfold correctedBound
  norm_num only [Nat.reduceAdd, Nat.cast_ofNat]
  simp only [div_eq_mul_inv] at pairTerm six queryTerm ⊢
  linear_combination pairTerm + six + queryTerm

/-- If the square of the global number of challenge slots fits in the salt
space, the sixfold occupancy probability is at most 1/|S|². The pair term
fits in one message guess for every positive combined query cap. -/
theorem exists_paper_bound_salted (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (u cap qG qP : ℕ) (dummy : M) (A : Attacker u PK M S C R)
    (hg : ∀ pk, Within STEventTrace.hashCost (A pk) qG)
    (hp : ∀ pk, Within USimulation.pcoCost (A pk) qP)
    (budget : (u*cap)^2 ≤ Fintype.card S) :
    let Q := max 1 (qG+qP)
    ∃ (B : BaseTest u PK M C) (legal : probFailure (experiment P cap B) = 0),
      searchAdvantage (runROM (Games.owPCA (STU.st (K:=K) P) u cap (fun pk => STSecret.withG (A pk)))) ≤
        (if qP = 0 then 0 else ((qG + qP + u*cap : ℕ) : ℝ) * u * (STSecret.oneKeyFailure P total).toReal) +
        6 * (Q : ℝ) / Fintype.card M + 1 / (Fintype.card S : ℝ)^2 + (cap : ℝ) / Fintype.card M +
        2 * indAdvantage (experiment P cap B) legal := by
  let N := u*cap
  have pairs : N.choose 2 ≤ max 1 (qG+qP) * Fintype.card S := calc
    N.choose 2 ≤ N^2 := Nat.choose_le_pow N 2
    _ ≤ Fintype.card S := budget
    _ = 1 * Fintype.card S := (one_mul _).symm
    _ ≤ _ := Nat.mul_le_mul_right _ (le_max_left _ _)
  apply exists_paper_bound (K:=K) P total u cap qG qP _ _ dummy A hg hp (le_max_right _ _) pairs
  have hs : 0 < (Fintype.card S : ℝ) := by exact_mod_cast Fintype.card_pos
  have six : (N.choose 6 : ℝ) ≤ (Fintype.card S : ℝ)^3 := by
    exact_mod_cast calc
      N.choose 6 ≤ N^6 := Nat.choose_le_pow N 6
      _ = (N^2)^3 := by ring
      _ ≤ (Fintype.card S)^3 := Nat.pow_le_pow_left budget _
  rw [div_le_div_iff₀ (pow_pos hs _) (pow_pos hs _)]
  calc
    _ ≤ (Fintype.card S : ℝ)^3 * (Fintype.card S : ℝ)^2 := mul_le_mul_of_nonneg_right six (pow_nonneg hs.le _)
    _ = _ := by ring

end
end Frodo.Security.Lemma2

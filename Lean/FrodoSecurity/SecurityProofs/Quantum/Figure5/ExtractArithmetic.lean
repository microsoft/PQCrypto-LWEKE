import SecurityProofs.Quantum.Figure5.QuantumCPA

/-! Numerical comparison of the single-target extractable CPA estimate with
amended Equation (4). Conditioning the derivation output contributes a
separate error once in each challenge-key branch. -/
namespace Frodo.Security.Figure5ExtractArithmetic
open Frodo Figure5Profile Figure5QuantumCPA QROM
open Frodo.KEM (Profile)
noncomputable section

/-- A positive schedule absorbs the cost of conditioning the seed/prekey pair
in the query-dependent term of Equation (4). The proof uses only that the pair
space is at least as large as the message space. -/
theorem positive (p : Profile) (b : Budget) (D q : ℕ) (ε a : ℝ)
    (hd : D ≤ b.depth) (hq : q ≤ b.totalQueries) (hD : 0 < D) (hqpos : 0 < q)
    (messages : (b.messages : ℕ) = Fintype.card (Field p)) (hε : 0 ≤ ε) (ha : ε ≤ a) :
    2 * Real.sqrt (2 / (Fintype.card (Pair p) : ℝ)) +
      2 * Real.sqrt ((D : ℝ) * (ε + 4 * (q : ℝ) / Fintype.card (Field p))) ≤ cpaBound b a := by
  let M : ℝ := Fintype.card (Field p)
  let A : ℝ := b.depth * a
  let B : ℝ := b.depth * (6 * (b.totalQueries : ℝ) / M) + 1 / (2:ℝ)^b.lambda
  have hM : 0 < M := by dsimp [M]; exact_mod_cast Fintype.card_pos (α := Field p)
  have hA : 0 ≤ A := mul_nonneg (Nat.cast_nonneg _) (hε.trans ha)
  have hB : 0 ≤ B := by dsimp [B]; positivity
  have hdepth : (D:ℝ) ≤ b.depth := by exact_mod_cast hd
  have hqueries : (q:ℝ) ≤ b.totalQueries := by exact_mod_cast hq
  have depth_one : (1:ℝ) ≤ b.depth := by exact_mod_cast hD.trans_le hd
  have queries_one : (1:ℝ) ≤ b.totalQueries := by exact_mod_cast hqpos.trans_le hq
  have pair : M ≤ (Fintype.card (Pair p) : ℝ) := by
    change (Fintype.card (Field p) : ℝ) ≤ (Fintype.card (Seed p × Field p) : ℝ)
    rw [Fintype.card_prod, Nat.cast_mul]
    apply le_mul_of_one_le_left (Nat.cast_nonneg _)
    exact_mod_cast Fintype.card_pos (α := Seed p)
  have count : 4 * (q : ℝ) ≤ 6 * b.totalQueries := by linarith
  have countBound : (D : ℝ) * (4 * q / M) ≤ B :=
    le_add_of_le_of_nonneg (mul_le_mul hdepth (div_le_div_of_nonneg_right count hM.le)
      (by positivity) (Nat.cast_nonneg _)) (by positivity)
  have cellBound : 2 / (Fintype.card (Pair p) : ℝ) ≤ B := by
    calc
      _ ≤ 2 / M := div_le_div_of_nonneg_left (by norm_num) hM pair
      _ ≤ 6 * b.totalQueries / M := div_le_div_of_nonneg_right (by linarith) hM.le
      _ ≤ b.depth * (6 * b.totalQueries / M) := le_mul_of_one_le_left (by positivity) depth_one
      _ ≤ B := le_add_of_nonneg_right (by positivity)
  have advBound : (D : ℝ) * ε ≤ A := mul_le_mul hdepth ha hε (Nat.cast_nonneg _)
  have radical : Real.sqrt ((D : ℝ) * (ε + 4 * q / M)) ≤ Real.sqrt A + Real.sqrt B := by
    rw [mul_add]
    apply Real.sqrt_le_iff.mpr ⟨by positivity, ?_⟩
    rw [add_sq, Real.sq_sqrt hA, Real.sq_sqrt hB]
    linarith [mul_nonneg (Real.sqrt_nonneg A) (Real.sqrt_nonneg B)]
  have collision : 0 ≤ (b.users : ℝ) * b.challenges * (b.challenges - 1 : ℕ) /
      (M * (2:ℝ)^b.saltBits) := by positivity
  unfold cpaBound
  rw [messages]
  change 2 * _ + 2 * Real.sqrt ((D : ℝ) * (ε + 4 * q / M)) ≤ 4 * Real.sqrt A + _ + 4 * Real.sqrt B
  linarith [Real.sqrt_le_sqrt cellBound, Real.sqrt_nonneg A]

/-- Exact equality of the zero-query branches implies the advertised bound
regardless of the reported PKE advantage. -/
theorem cpaBound_nonneg (b : Budget) (a : ℝ) : 0 ≤ cpaBound b a := by
  unfold cpaBound
  positivity

end
end Frodo.Security.Figure5ExtractArithmetic

import SecurityProofs.Correctness.FailureIntegral
import SecurityProofs.Correctness.PackedConvolution

/-! The two initial packed integers encode the weighted atoms for a Table 3
error and a product of two independent errors. Duplicate products accumulate
in the same coefficient. -/
namespace Frodo.Security.FailureSeedLaw
open FailureLaw FailureIntegral FailurePacked PackedConvolution Spreadness
open scoped BigOperators
noncomputable section

private theorem pack_seed {T : Type} [Fintype T] (N : ℕ) (pos weight : T → ℕ)
    (valid : ∀ t, pos t < N) :
    (∑ t, bit (pos t) (weight t)) =
       pack base N (fun k => ∑ t, if pos t = k then weight t else 0) := by
  classical
  unfold pack
  simp only [Finset.sum_mul, ite_mul, zero_mul]
  rw [Finset.sum_comm]
  apply Finset.sum_congr rfl
  intro t _
  simp [valid, bit, Nat.shiftLeft_eq, base, pow_mul]

private theorem signed_bounds (l : Level) :
    (∀ i : Index l, -(radius l : ℤ) ≤ SamplerLaw.signed l i ∧ SamplerLaw.signed l i < radius l) ∧
    (∀ i j : Index l, -(radius l : ℤ) ≤ SamplerLaw.signed l i * SamplerLaw.signed l j ∧
      SamplerLaw.signed l i * SamplerLaw.signed l j < radius l) := by
  cases l <;> decide +kernel

private theorem shift_lt {r : ℕ} {z : ℤ} (h : -(r:ℤ) ≤ z ∧ z < r) : shifted r z < 2*r := by
  unfold shifted; omega

private theorem shift_iff {r k : ℕ} {z : ℤ} (h : -(r:ℤ) ≤ z) :
    shifted r z = k ↔ z = (k:ℤ)-r := by unfold shifted; omega

theorem seed_rep (l : Level) :
    ∃ a : ℕ → ℕ, seedValue l (radius l) = pack base (2*radius l) a ∧
      ∀ i < 2*radius l, (a i : ℝ) / scale ≤ mass (noise l) ((i:ℤ)-radius l) := by
  let r := radius l
  refine ⟨_, pack_seed (2*r) (fun i => shifted r (SamplerLaw.signed l i))
    (fun i => entry l i*(scale/65536)) (fun i => shift_lt ((signed_bounds l).1 i)), ?_⟩
  intro k _
  rw [noise_atom, Nat.cast_sum, Finset.sum_div]
  apply Finset.sum_le_sum
  intro i _
  by_cases hi : SamplerLaw.signed l i = (k:ℤ)-r
  · rw [if_pos ((shift_iff ((signed_bounds l).1 i).1).2 hi), if_pos hi]
    simp only [entry, Nat.cast_mul]
    have hsc : ((scale / 65536 : ℕ) : ℝ) / (scale : ℝ) = (65536 : ℝ)⁻¹ := by
      have hdiv : scale = 2 ^ 304 * 65536 := by
        rw [scale, precision, show (320 : ℕ) = 304 + 16 by rfl, pow_add]; rfl
      have h1 : scale / 65536 = 2 ^ 304 := by rw [hdiv, Nat.mul_div_cancel _ (by decide)]
      rw [h1, hdiv]; push_cast; field_simp
    rw [mul_div_assoc, hsc, ← div_eq_mul_inv]
  · rw [if_neg (fun e => hi ((shift_iff ((signed_bounds l).1 i).1).1 e)), if_neg hi]
    simp

theorem product_rep (l : Level) :
    ∃ a : ℕ → ℕ, productValue l (radius l) = pack base (2*radius l) a ∧
      ∀ i < 2*radius l, (a i : ℝ) / scale ≤ mass (prodLaw (noise l)) ((i:ℤ)-radius l) := by
  let r := radius l
  let pos := fun ij : Index l × Index l => shifted r (SamplerLaw.signed l ij.1 * SamplerLaw.signed l ij.2)
  let wt := fun ij : Index l × Index l => entry l ij.1 * entry l ij.2 * (scale / 65536^2)
  refine ⟨fun k => ∑ ij : Index l × Index l, if pos ij = k then wt ij else 0, ?_, ?_⟩
  · simpa only [productValue, Fintype.sum_prod_type, pos, wt] using
      (pack_seed (2*r) pos wt (fun ij => shift_lt ((signed_bounds l).2 ij.1 ij.2)))
  · intro k _
    rw [product_atom]
    simp only [Fintype.sum_prod_type, pos, wt, Nat.cast_sum, Finset.sum_div]
    apply Finset.sum_le_sum
    intro i _
    apply Finset.sum_le_sum
    intro j _
    by_cases hi : SamplerLaw.signed l i * SamplerLaw.signed l j = (k:ℤ)-r
    · rw [if_pos ((shift_iff ((signed_bounds l).2 i j).1).2 hi), if_pos hi]
      simp only [entry, Nat.cast_mul]
      have hsc : ((scale / 65536 ^ 2 : ℕ) : ℝ) / (scale : ℝ) = ((65536 : ℝ) ^ 2)⁻¹ := by
        have hdiv : scale = 2 ^ 288 * 65536 ^ 2 := by
          rw [scale, precision, show (320 : ℕ) = 288 + 32 by rfl, pow_add,
            show (2 : ℕ) ^ 32 = 65536 ^ 2 by decide]
        have h1 : scale / 65536 ^ 2 = 2 ^ 288 := by rw [hdiv, Nat.mul_div_cancel _ (by decide)]
        rw [h1, hdiv]; push_cast; field_simp; ring
      rw [mul_div_assoc, hsc, ← div_eq_mul_inv]
    · rw [if_neg (fun e => hi ((shift_iff ((signed_bounds l).2 i j).1).1 e)), if_neg hi]
      simp

end
end Frodo.Security.FailureSeedLaw

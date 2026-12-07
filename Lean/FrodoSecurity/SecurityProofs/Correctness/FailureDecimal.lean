import SecurityProofs.Correctness.FailurePacked
import Mathlib.Analysis.SpecialFunctions.Pow.Real

/-! The integer certificate compares tenth powers so that the published
decimal exponent is certified exactly, without real-number approximation. -/
namespace Frodo.Security.FailurePacked

theorem pass_implies_strict (l : Spreadness.Level) (r n t : ℕ) (ok : passes l r n t = true) :
    (64 : ℝ) * (1 - (goodNumerator l r n : ℝ)/scale) < (2:ℝ)^(-(t:ℝ)/10) := by
  let k := goodNumerator l r n
  change decide (k ≤ scale ∧ (64*(scale-k))^10 <<< t < scale^10) = true at ok
  have ⟨hk,bound⟩ := of_decide_eq_true ok
  rw [Nat.shiftLeft_eq] at bound
  have hs : (0:ℝ) < scale := by exact_mod_cast (show 0 < 2^precision from pow_pos (by decide) _)
  have scaled : (64*((scale:ℝ)-k))^10 * (2:ℝ)^t < (scale:ℝ)^10 := by
    rw [← Nat.cast_sub hk]
    exact_mod_cast bound
  have ratio : (64:ℝ)*(1-(k:ℝ)/scale) = 64*((scale:ℝ)-k)/scale := by
    field_simp
  have hr : 0 ≤ (64:ℝ)*(1-(k:ℝ)/scale) := by
    rw [ratio]
    exact div_nonneg (mul_nonneg (by norm_num) (sub_nonneg.mpr (by exact_mod_cast hk))) hs.le
  apply (pow_lt_pow_iff_left₀ hr (Real.rpow_nonneg (by norm_num) _) (show 10 ≠ 0 by decide)).mp
  rw [ratio,div_pow]
  have rhs : ((2:ℝ)^(-(t:ℝ)/10))^(10:ℕ) = 1/(2:ℝ)^t := by
    rw [← Real.rpow_natCast _ 10, ← Real.rpow_mul (by norm_num : (0:ℝ) ≤ 2)]
    rw [show -(t:ℝ)/10 * (10:ℕ) = -(t:ℝ) by norm_num, Real.rpow_neg (by norm_num : (0:ℝ) ≤ 2),
      Real.rpow_natCast,one_div]
  rw [rhs, div_lt_div_iff₀ (pow_pos hs _) (by positivity),one_mul]
  exact scaled

theorem pass_implies_real (l : Spreadness.Level) (r n t : ℕ) (ok : passes l r n t = true) :
    (64 : ℝ) * (1 - (goodNumerator l r n : ℝ)/scale) ≤ (2:ℝ)^(-(t:ℝ)/10) :=
  (pass_implies_strict l r n t ok).le

end Frodo.Security.FailurePacked

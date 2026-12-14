import Mathlib.Analysis.SpecialFunctions.Trigonometric.Bounds
import Mathlib.Tactic.Linarith
import Mathlib.Tactic.Ring

/-! Scalar estimates for a uniformly randomized number of amplitude-amplification
iterations. The input to these estimates is the success angle of a reversible
experiment. Its success probability before amplification is sin² θ. -/
namespace Frodo.Security.RewindAmplify
open Real Finset
noncomputable section

/-- Mean success probability for a uniform choice of 0 through L−1 iterations. -/
def average (L : ℕ) (θ : ℝ) : ℝ :=
  (∑ j ∈ range L, sin ((2 * (j : ℝ) + 1) * θ) ^ 2) / L

private theorem odd_squares (L : ℕ) :
    (∑ j ∈ range L, (2 * (j : ℝ) + 1) ^ 2) = (4 * (L : ℝ) ^ 2 - 1) / 3 * L := by
  induction L with
  | zero => simp
  | succ n ih => rw [sum_range_succ, Nat.cast_succ, ih]; ring

private theorem sine_multiple (n : ℕ) (θ : ℝ) :
    |sin (n * θ)| ≤ n * |sin θ| := by
  induction n with
  | zero => simp
  | succ n ih =>
    rw [Nat.cast_succ, add_mul, one_mul, sin_add]
    apply (abs_add_le _ _).trans
    rw [abs_mul, abs_mul, add_mul, one_mul]
    apply add_le_add
    · exact (mul_le_of_le_one_right (abs_nonneg _) (abs_cos_le_one _)).trans ih
    · exact mul_le_of_le_one_left (abs_nonneg _) (abs_cos_le_one _)

theorem upper (L : ℕ) (hL : 1 ≤ L) (θ : ℝ) :
    average L θ ≤ (4 * (L : ℝ) ^ 2 - 1) / 3 * sin θ ^ 2 := by
  have pos : 0 < (L : ℝ) := by exact_mod_cast hL
  unfold average
  apply (div_le_iff₀ pos).mpr
  calc
    _ ≤ ∑ j ∈ range L, (2 * (j : ℝ) + 1) ^ 2 * sin θ ^ 2 := by
      apply sum_le_sum
      intro j _
      have h := pow_le_pow_left₀ (abs_nonneg _) (sine_multiple (2*j+1) θ) 2
      rw [sq_abs, mul_pow, sq_abs] at h
      push_cast at h
      exact h
    _ = _ := by rw [← sum_mul, odd_squares]; ring

/-- This identity stays valid at angles 0 and π/2. -/
private theorem telescoping (L : ℕ) (θ : ℝ) :
    4 * sin (2*θ) * (∑ j ∈ range L, sin ((2 * (j : ℝ) + 1) * θ) ^ 2) =
    2 * L * sin (2*θ) - sin (4 * L * θ) := by
  induction L with
  | zero => simp
  | succ n ih =>
    rw [sum_range_succ, Nat.cast_succ, mul_add, ih, sin_sq_eq_half_sub]
    have h := sin_sub_sin (4 * ((n : ℝ)+1) * θ) (4 * n * θ)
    rw [show (4 * ((n : ℝ)+1) * θ - 4 * n * θ) / 2 = 2 * θ by ring,
      show (4 * ((n : ℝ)+1) * θ + 4 * n * θ) / 2 = 2 * ((2*n+1) * θ) by ring] at h
    linarith

private theorem quarter (L : ℕ) (hL : 1 ≤ L) (θ : ℝ) (hs : 0 < sin (2*θ))
    (h : sin (4*L*θ) ≤ L * sin (2*θ)) : 1 ≤ 4 * average L θ := by
  have pos : 0 < (L : ℝ) := by exact_mod_cast hL
  rw [average, ← mul_div_assoc, le_div_iff₀ pos, one_mul]
  apply le_of_mul_le_mul_left _ hs
  linarith [telescoping L θ]

private theorem small_angle (L : ℕ) (θ : ℝ) (h0 : 0 ≤ θ) (h1 : 2*θ ≤ π/2)
    (h : L * sin (2*θ) ≤ 1) : 4*L*θ ≤ π := by
  have est : 4*L*θ/π ≤ L * sin (2*θ) := calc
    _ = L * (2/π * (2*θ)) := by ring
    _ ≤ _ := mul_le_mul_of_nonneg_left (mul_le_sin (by linarith) h1) (Nat.cast_nonneg _)
  simpa using (div_le_iff₀ pi_pos).mp (est.trans h)

private theorem small_lower (L : ℕ) (hL : 1 ≤ L) (θ : ℝ) (h0 : 0 ≤ θ)
    (h : 4*L*θ ≤ π) : (L : ℝ)^2 * sin θ ^ 2 ≤ 4 * average L θ := by
  have one : 1 ≤ (L : ℝ) := by exact_mod_cast hL
  have pos : 0 < (L : ℝ) := by linarith
  have hθ : θ ≤ π := by nlinarith
  have base := sin_nonneg_of_nonneg_of_le_pi h0 hθ
  have half : 1/2 ≤ 2/π := (le_div_iff₀ pi_pos).mpr (by linarith [pi_le_four])
  rw [average, ← mul_div_assoc, le_div_iff₀ pos]
  calc
    _ ≤ (∑ j ∈ range L, (2 * (j : ℝ) + 1) ^ 2) * sin θ ^ 2 := by
      rw [odd_squares, mul_right_comm ((L : ℝ)^2)]
      have hsq : (L : ℝ)^2 ≤ (4 * (L : ℝ)^2 - 1) / 3 := by nlinarith
      exact mul_le_mul_of_nonneg_right (mul_le_mul_of_nonneg_right hsq pos.le) (sq_nonneg _)
    _ ≤ _ := by
      rw [sum_mul, Finset.mul_sum]
      apply sum_le_sum
      intro j hj
      have n : (j : ℝ) + 1 ≤ L := by exact_mod_cast mem_range.mp hj
      have bound : (2 * (j : ℝ) + 1) * θ ≤ π / 2 := by nlinarith
      have est : (2 * (j : ℝ) + 1) * sin θ ≤ 2 * sin ((2 * (j : ℝ) + 1) * θ) := by
        have s := mul_le_sin (by positivity) bound
        have b := mul_le_mul_of_nonneg_right half (show 0 ≤ (2 * (j : ℝ) + 1) * θ by positivity)
        have z := mul_le_mul_of_nonneg_left (sin_le h0) (show 0 ≤ 2 * (j : ℝ) + 1 by positivity)
        linarith
      have sq := pow_le_pow_left₀ (by positivity) est 2
      rw [mul_pow, mul_pow] at sq
      norm_num at sq
      exact sq

private theorem endpoint (L : ℕ) (hL : 1 ≤ L) : average L (π / 2) = 1 := by
  have h (j : ℕ) : sin ((2 * (j : ℝ) + 1) * (π / 2)) ^ 2 = 1 := by
    rw [show (2 * (j : ℝ) + 1) * (π / 2) = π / 2 + j * π by ring,
      sin_add_nat_mul_pi, sin_pi_div_two, mul_one, ← pow_mul, Nat.mul_comm, pow_mul]
    norm_num
  have pos : 0 < (L : ℝ) := by exact_mod_cast hL
  simp [average, h, pos.ne']

theorem lower_of_le (L : ℕ) (hL : 1 ≤ L) (k : ℝ) (hk : k ≤ (L : ℝ)^2)
    (θ : ℝ) (h0 : 0 ≤ θ) (h1 : θ ≤ π / 2) :
    min 1 (k * sin θ ^ 2) ≤ 4 * average L θ := by
  rcases eq_or_lt_of_le h0 with hzero | hpos
  · subst θ
    simp [average]
  rcases eq_or_lt_of_le h1 with hend | hlt
  · rw [hend, endpoint L hL]
    exact (min_le_left _ _).trans (by norm_num)
  have hs := sin_pos_of_pos_of_lt_pi (show 0 < 2*θ by linarith) (by linarith)
  rcases le_total 1 (L * sin (2*θ)) with large | small
  · exact (min_le_left _ _).trans (quarter L hL θ hs ((sin_le_one _).trans large))
  rcases le_total (2*θ) (π/2) with low | high
  · exact (min_le_right _ _).trans ((mul_le_mul_of_nonneg_right hk (sq_nonneg _)).trans
      (small_lower L hL θ h0 (small_angle L θ h0 low small)))
  · have small' : L * sin (2*(π/2-θ)) ≤ 1 := by
      rw [show 2*(π/2-θ) = π-2*θ by ring, sin_pi_sub]
      exact small
    have endAngle := small_angle L _ (by linarith) (by linarith) small'
    have gap : 0 ≤ π/2 - θ := by linarith
    have sn := sin_nonneg_of_nonneg_of_le_pi (by positivity) endAngle
    have nonpos : sin (4*L*θ) ≤ 0 := by
      rw [show 4*L*θ = L*(2*π) - 4*L*(π/2-θ) by ring, sin_nat_mul_two_pi_sub]
      exact neg_nonpos.mpr sn
    exact (min_le_left _ _).trans (quarter L hL θ hs
      (nonpos.trans (mul_nonneg (Nat.cast_nonneg _) hs.le)))

theorem lower (L d : ℕ) (hL : 1 ≤ L) (hd : 2 * d ≤ L ^ 2)
    (θ : ℝ) (h0 : 0 ≤ θ) (h1 : θ ≤ π / 2) :
    min 1 (2 * (d : ℝ) * sin θ ^ 2) ≤ 4 * average L θ :=
  lower_of_le L hL _ (by exact_mod_cast hd) θ h0 h1

/-- Randomized amplification written in terms of the original hit probability. -/
def success (L : ℕ) (p : ℝ) : ℝ := average L (arcsin (Real.sqrt p))

theorem success_bounds (L : ℕ) (hL : 1 ≤ L) (k : ℝ) (hk : k ≤ (L : ℝ)^2)
    (p : ℝ) (h0 : 0 ≤ p) (h1 : p ≤ 1) :
    min 1 (k * p) ≤ 4 * success L p ∧
      success L p ≤ (4 * (L : ℝ) ^ 2 - 1) / 3 * p := by
  have h := sin_arcsin (show -1 ≤ Real.sqrt p by linarith [sqrt_nonneg p]) (sqrt_le_one.mpr h1)
  simpa only [success, h, sq_sqrt h0] using And.intro
    (lower_of_le L hL k hk _ (arcsin_nonneg.mpr (sqrt_nonneg p)) (arcsin_le_pi_div_two _))
    (upper L hL (arcsin (Real.sqrt p)))

end
end Frodo.Security.RewindAmplify

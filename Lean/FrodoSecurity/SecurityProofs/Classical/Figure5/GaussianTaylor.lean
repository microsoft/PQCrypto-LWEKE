import SecurityProofs.Classical.Figure5.GaussianRect
import Mathlib.Analysis.Calculus.Taylor
import Mathlib.Analysis.SpecialFunctions.Integrals.Basic

/-! Lower Gaussian atom certificates from exact integration of the odd Taylor
polynomial of exp(-u). The rational upper bound for √(2π) is an input so
the same construction supports different requested accuracies. -/
namespace Frodo.Security.Figure5GaussianTaylor

open MeasureTheory ProbabilityTheory
open Frodo.KEM (Profile)
open Figure5GaussianRect (sd sd_pos sd_eq)
open scoped ENNReal NNReal

private theorem within_exp (u : ℝ) (hu : 0 < u) (j : ℕ) (x : ℝ) (hx : x ∈ Set.Icc 0 u) :
    iteratedDerivWithin j (fun t : ℝ => Real.exp ((-1)*t)) (Set.Icc 0 u) x =
      (-1 : ℝ)^j * Real.exp ((-1)*x) := by
  have smooth : ContDiff ℝ j (fun t : ℝ => Real.exp ((-1)*t)) :=
    Real.contDiff_exp.comp (contDiff_const.mul contDiff_id)
  calc
    _ = iteratedDeriv j (fun t : ℝ => Real.exp ((-1)*t)) x := by
      rw [iteratedDerivWithin_eq_iteratedFDerivWithin, iteratedDeriv_eq_iteratedFDeriv,
        iteratedFDerivWithin_eq_iteratedFDeriv (uniqueDiffOn_Icc hu)
          smooth.contDiffAt hx]
    _ = _ := congrFun (iteratedDeriv_exp_const_mul j (-1)) x

/-- The Lagrange remainder is nonnegative after every odd Taylor degree. -/
theorem odd_sum_le (m : ℕ) (u : ℝ) (hu : 0 ≤ u) :
    ∑ j ∈ Finset.range (2*m+2), (-u)^j / (j.factorial:ℝ) ≤ Real.exp (-u) := by
  rcases hu.eq_or_lt with rfl | hu
  · rw [Finset.sum_eq_single 0]
    · simp
    · intro j hj h0; simp [zero_pow h0]
    · simp
  let f := fun t : ℝ => Real.exp ((-1)*t)
  let n := 2*m+1
  have smooth : ContDiffOn ℝ n f (Set.uIcc 0 u) := by
    exact (Real.contDiff_exp.comp (contDiff_const.mul contDiff_id)).contDiffOn
  have huIcc : Set.uIcc 0 u = Set.Icc 0 u := Set.uIcc_of_le hu.le
  have huIoo : Set.uIoo 0 u = Set.Ioo 0 u := Set.uIoo_of_lt hu
  have diff : DifferentiableOn ℝ (iteratedDerivWithin n f (Set.uIcc 0 u)) (Set.uIoo 0 u) := by
    rw [huIcc, huIoo]
    apply DifferentiableOn.congr (f := fun x : ℝ => (-1:ℝ)^n * Real.exp ((-1)*x)) (by fun_prop)
    exact fun x hx => within_exp u hu n x (Set.Ioo_subset_Icc_self hx)
  obtain ⟨t, ht, e⟩ := taylor_mean_remainder_lagrange hu.ne smooth diff
  rw [huIcc] at e
  rw [huIoo] at ht
  have pe : taylorWithinEval f n (Set.Icc 0 u) 0 u =
      ∑ j ∈ Finset.range (2*m+2), (-u)^j / (j.factorial:ℝ) := by
    rw [taylor_within_apply]
    apply Finset.sum_congr rfl
    intro j hj
    rw [within_exp u hu j 0 ⟨le_rfl,hu.le⟩]
    simp only [sub_zero, mul_zero, Real.exp_zero, mul_one, smul_eq_mul,← mul_pow]
    rw [div_eq_inv_mul]
    ring
  have even : (-1:ℝ)^(n+1) = 1 := by
    rw [show n+1=2*(m+1) by dsimp [n]; omega,pow_mul]; norm_num
  rw [within_exp u hu _ t (Set.Ioo_subset_Icc_self ht), even,one_mul, pe] at e
  have pos : 0 ≤ Real.exp ((-1)*t) * (u-0)^(n+1) / ((n+1).factorial:ℝ) := by rw [sub_zero]; positivity
  dsimp only [f] at e
  rw [neg_one_mul] at e
  linarith

/-- Coefficient of the degree 2j monomial in the density's unnormalized polynomial. -/
def coeff (p : Profile) (j : ℕ) : ℚ :=
  ((-1)/(2*(sd p)^2))^j / j.factorial

/-- Exact integral of the polynomial between rational endpoints. -/
def area (p : Profile) (m : ℕ) (a b : ℚ) : ℚ :=
  ∑ j ∈ Finset.range (2*m+2), coeff p j * ((b^(2*j+1)-a^(2*j+1))/(2*j+1:ℕ))

def bin (p : Profile) (m : ℕ) (norm : ℚ) (z : ℤ) : ℚ :=
  max 0 (area p m ((z:ℚ)-1/2) ((z:ℚ)+1/2) / (norm * sd p))

theorem bin_nonneg (p : Profile) (m : ℕ) (norm : ℚ) (z : ℤ) : 0 ≤ bin p m norm z :=
  le_max_left _ _

private def poly (p : Profile) (m : ℕ) (x : ℝ) : ℝ :=
  ∑ j ∈ Finset.range (2*m+2), (coeff p j:ℝ) * x^(2*j)

private theorem poly_le (p : Profile) (m : ℕ) (x : ℝ) :
    poly p m x ≤ Real.exp (-(x^2/(2*(sd p:ℝ)^2))) := by
  apply le_trans _ (odd_sum_le m _ (by positivity))
  apply le_of_eq
  unfold poly
  apply Finset.sum_congr rfl
  intro j hj
  simp only [coeff,Rat.cast_div,Rat.cast_pow,Rat.cast_neg,Rat.cast_one,Rat.cast_mul,
    Rat.cast_ofNat,Rat.cast_natCast,pow_mul]
  rw [div_mul_eq_mul_div,← mul_pow]
  congr 2
  ring

private theorem integral_poly (p : Profile) (m : ℕ) (a b : ℚ) :
    (∫ x in (a:ℝ)..(b:ℝ), poly p m x) = (area p m a b : ℝ) := by
  unfold poly area
  have C (j : ℕ) : Continuous (fun x : ℝ => (coeff p j:ℝ) * x^(2*j)) := by fun_prop
  have hsum : ∀ s : Finset ℕ,
      (∫ x in (a:ℝ)..(b:ℝ), ∑ j ∈ s, (coeff p j:ℝ) * x^(2*j)) =
        ∑ j ∈ s, ∫ x in (a:ℝ)..(b:ℝ), (coeff p j:ℝ) * x^(2*j) := by
    intro s
    classical
    induction s using Finset.induction_on with
    | empty => simp
    | insert j s hj ih =>
      simp only [Finset.sum_insert hj]
      rw [intervalIntegral.integral_add ((C j).intervalIntegrable _ _)
        ((by fun_prop : Continuous fun x => ∑ k ∈ s, (coeff p k : ℝ) * x ^ (2 * k)).intervalIntegrable _ _), ih]
  rw [hsum]
  push_cast
  apply Finset.sum_congr rfl
  intro j hj
  rw [intervalIntegral.integral_const_mul, integral_pow]
  push_cast
  rfl

/-- Every positive rational upper bound on √(2π) gives a certified lower
bound for each rounded atom. -/
theorem bin_le (p : Profile) (m : ℕ) (norm : ℚ) (hn : Real.sqrt (2*Real.pi) ≤ (norm:ℝ))
    (z : ℤ) : (bin p m norm z : ℝ) ≤ (NoiseOWGaussian.law (NoiseOWGaussian.scale p) z).toReal := by
  let a : ℚ := (z:ℚ)-1/2
  let b : ℚ := (z:ℚ)+1/2
  let v : ℝ≥0 := ⟨(NoiseOWGaussian.sigma p)^2,by positivity⟩
  let f := fun x : ℝ => Real.exp (-(x^2/(2*(sd p:ℝ)^2)))
  let den : ℝ := Real.sqrt (2*Real.pi)*(sd p:ℝ)
  have ab : (a:ℝ) ≤ (b:ℝ) := by dsimp [a,b]; push_cast; linarith
  have hs : 0 < (sd p:ℝ) := by exact_mod_cast sd_pos p
  have hv : v ≠ 0 := by
    have : (0 : ℝ) < (v:ℝ) := by dsimp [v]; rw [← sd_eq]; exact sq_pos_of_pos hs
    exact NNReal.coe_ne_zero.mp (ne_of_gt this)
  have hden : 0 < den := by dsimp [den]; positivity
  have hn' : den ≤ (norm:ℝ)*(sd p:ℝ) := mul_le_mul_of_nonneg_right hn hs.le
  have hdens (x : ℝ) : gaussianPDFReal 0 v x = f x / den := by
    unfold gaussianPDFReal
    have hv' : (v : ℝ) = (sd p : ℝ) ^ 2 := by
      change (NoiseOWGaussian.sigma p) ^ 2 = (sd p : ℝ) ^ 2
      rw [← sd_eq]
    have hsq : Real.sqrt (2 * Real.pi * ((sd p : ℝ) ^ 2)) = Real.sqrt (2 * Real.pi) * (sd p : ℝ) := by
      rw [Real.sqrt_mul (by positivity), Real.sqrt_sq hs.le]
    dsimp [den, f]
    rw [hv', hsq, sub_zero, neg_div]
    ring
  have area_le : (area p m a b:ℝ) ≤ ∫ x in (a:ℝ)..(b:ℝ), f x := by
    rw [← integral_poly]
    apply intervalIntegral.integral_mono_on ab
    · apply Continuous.intervalIntegrable
      unfold poly
      fun_prop
    · apply Continuous.intervalIntegrable
      dsimp [f]; fun_prop
    · exact fun x _ => poly_le p m x
  have fint : 0 ≤ ∫ x in (a:ℝ)..(b:ℝ), f x := by
    apply intervalIntegral.integral_nonneg ab
    exact fun x _ => (Real.exp_pos _).le
  have normed := div_le_div₀ fint area_le hden hn'
  rw [NoiseOWGaussian.target_atom]
  change (max 0 (area p m a b / (norm * sd p)):ℚ) ≤
    ((gaussianReal 0 v) (Set.Ico ((z:ℝ)-1/2) ((z:ℝ)+1/2))).toReal
  have ea : (a:ℝ) = (z:ℝ)-1/2 := by simp [a]
  have eb : (b:ℝ) = (z:ℝ)+1/2 := by simp [b]
  rw [← ea,← eb, gaussianReal_apply_eq_integral 0 hv, ENNReal.toReal_ofReal
    (integral_nonneg fun x => gaussianPDFReal_nonneg 0 v x),
    integral_Ico_eq_integral_Ioo, ← integral_Ioc_eq_integral_Ioo,
    ← intervalIntegral.integral_of_le ab]
  simp_rw [hdens,div_eq_mul_inv,intervalIntegral.integral_mul_const]
  push_cast
  apply max_le
  · positivity
  · simpa only [div_eq_mul_inv] using normed

end Frodo.Security.Figure5GaussianTaylor

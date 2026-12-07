import SecurityProofs.Lattice.DGSFiber
import SecurityProofs.Lattice.SmoothingTV

/-! # Remark 3 ([Pei10, Theorem 3.1]): Variable-Width DGS from Fixed-Width Cosets

Proves Remark 3 on p. 41 of Glabush et al. (ePrint 2025/1861): when `r ≥ η_ε(L*)`
(i.e. `SmoothingAt (lattice D) r ε` for `0 ≤ ε < 1`), a variable-width discrete
Gaussian oracle `D_{L*, s}` for any `s ≥ r` can be simulated using only a
fixed-width coset oracle `D_{L* - e, r}` (sampling continuous Gaussian
`e ~ N(0, (s^2 - r^2)/(2π) I_n)` and returning `e + X` for `X ← D_{L* - e, r}`).

Per sample, every lattice point `k ∈ ℤ^n` satisfies the exact likelihood-ratio
sandwich `((1 - ε) / (1 + ε)) · D_{L*, s}(k) ≤ sim(k) ≤ ((1 + ε) / (1 - ε)) · D_{L*, s}(k)`,
giving statistical (total variation) distance at most `2ε / (1 + ε) ≤ 2ε ≤ 8ε`
(sharper than the printed `8ε` from [Pei10, Theorem 3.1]). For any adaptive
`BDDwDGS` algorithm making at most `N` variable-width queries `s_j ≥ r`, replacing
the variable-width oracle by the fixed-width coset simulator shifts every output
event probability by at most `N · (2ε / (1 + ε)) ≤ 8 N ε`.
-/
namespace Frodo.Security.Lattice.BDDRemark3
open MeasureTheory ProbabilityTheory Set
open BDDBasisMetric BDDPrimalFold BDDPrimalAgreement BDDCovariance BDDMetricCoset BDDDGSFiber
open scoped InnerProductSpace Real NNReal ENNReal BigOperators
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 1200000

variable {n : ℕ}

/-! ### Part 1: Fixed-Width Coset Discrete Gaussian `D_{L* - e, r}` -/

/-- Unnormalized Gaussian weight of lattice point `D (ints k)` in coset `L* - e`
at fixed width `r > 0`: `ρ_r(D(k) - e) = exp(-π ‖D(k) - e‖² / r²)`. -/
def cosetWeight (D : E n ≃L[ℝ] E n) (r : ℝ) (e : E n) (k : IVec n) : ℝ :=
  Real.exp (-π * (‖D (ints k) - e‖ ^ 2 / r ^ 2))

/-- Normalization constant `ρ_r(L* - e)` over `IVec n`. -/
def cosetNormalizer (D : E n ≃L[ℝ] E n) (r : ℝ) (e : E n) : ℝ≥0∞ :=
  ∑' k : IVec n, ENNReal.ofReal (cosetWeight D r e k)

theorem cosetWeight_pos (D : E n ≃L[ℝ] E n) (r : ℝ) (e : E n) (k : IVec n) :
    0 < cosetWeight D r e k := Real.exp_pos _

private theorem norm_sub_sq_lower (a b : E n) : ‖a‖ ^ 2 / 2 - ‖b‖ ^ 2 ≤ ‖a - b‖ ^ 2 := by
  have htri : ‖a‖ ≤ ‖a - b‖ + ‖b‖ := by simpa [sub_add_cancel] using norm_add_le (a - b) b
  have hsq : ‖a‖ ^ 2 ≤ (‖a - b‖ + ‖b‖) ^ 2 := pow_le_pow_left₀ (norm_nonneg _) htri 2
  nlinarith [sq_nonneg (‖a - b‖ - ‖b‖)]

theorem cosetWeight_le (D : E n ≃L[ℝ] E n) {r : ℝ} (hr : 0 < r) (e : E n) (k : IVec n) :
    cosetWeight D r e k ≤ Real.exp (π * (‖e‖ ^ 2 / r ^ 2)) * BDDDGSFiber.weight D (Real.sqrt 2 * r) k := by
  unfold cosetWeight BDDDGSFiber.weight
  rw [← Real.exp_add, Real.exp_le_exp]
  have hr2 : 0 < r ^ 2 := sq_pos_of_pos hr
  have hsq2 : (Real.sqrt 2 * r) ^ 2 = 2 * r ^ 2 := by rw [mul_pow, Real.sq_sqrt (by positivity)]
  rw [hsq2]
  have hlow := norm_sub_sq_lower (D (ints k)) e
  have hdiv : ‖D (ints k)‖ ^ 2 / (2 * r ^ 2) - ‖e‖ ^ 2 / r ^ 2 ≤ ‖D (ints k) - e‖ ^ 2 / r ^ 2 := by
    have : ‖D (ints k)‖ ^ 2 / (2 * r ^ 2) - ‖e‖ ^ 2 / r ^ 2 = (‖D (ints k)‖ ^ 2 / 2 - ‖e‖ ^ 2) / r ^ 2 := by ring
    rw [this]
    exact div_le_div_of_nonneg_right hlow hr2.le
  nlinarith [Real.pi_pos]

theorem cosetWeight_summable (D : E n ≃L[ℝ] E n) {r : ℝ} (hr : 0 < r) (e : E n) :
    Summable (cosetWeight D r e) := by
  have hs := (BDDDGSFiber.summable D (Real.sqrt 2 * r) (by positivity)).mul_left (Real.exp (π * (‖e‖ ^ 2 / r ^ 2)))
  exact hs.of_nonneg_of_le (fun k => (cosetWeight_pos D r e k).le) (fun k => cosetWeight_le D hr e k)

theorem cosetNormalizer_pos (D : E n ≃L[ℝ] E n) (r : ℝ) (e : E n) :
    0 < cosetNormalizer D r e :=
  (ENNReal.ofReal_pos.mpr (cosetWeight_pos D r e 0)).trans_le
    (ENNReal.le_tsum (f := fun k => ENNReal.ofReal (cosetWeight D r e k)) 0)

theorem cosetNormalizer_ne_top (D : E n ≃L[ℝ] E n) {r : ℝ} (hr : 0 < r) (e : E n) :
    cosetNormalizer D r e ≠ ∞ := by
  rw [cosetNormalizer, ← ENNReal.ofReal_tsum_of_nonneg (fun k => (cosetWeight_pos D r e k).le)
    (cosetWeight_summable D hr e)]
  exact ENNReal.ofReal_ne_top

/-- Fixed-width coset discrete Gaussian oracle `D_{L* - e, r}` returned in
integer lattice coordinates `k ∈ ℤ^n` (corresponding to coset point `D(k) - e`,
so adding `e` returns the exact lattice point `D(k) ∈ L*`). -/
def cosetLaw (D : E n ≃L[ℝ] E n) (r : ℝ) (hr : 0 < r) (e : E n) : PMF (IVec n) :=
  PMF.normalize (fun k => ENNReal.ofReal (cosetWeight D r e k))
    (cosetNormalizer_pos D r e).ne' (cosetNormalizer_ne_top D hr e)

theorem cosetLaw_apply (D : E n ≃L[ℝ] E n) (r : ℝ) (hr : 0 < r) (e : E n) (k : IVec n) :
    cosetLaw D r hr e k = ENNReal.ofReal (cosetWeight D r e k) * (cosetNormalizer D r e)⁻¹ := rfl

theorem cosetLaw_toReal (D : E n ≃L[ℝ] E n) (r : ℝ) (hr : 0 < r) (e : E n) (k : IVec n) :
    (cosetLaw D r hr e k).toReal = cosetWeight D r e k / (cosetNormalizer D r e).toReal := by
  rw [cosetLaw_apply, ENNReal.toReal_mul, ENNReal.toReal_ofReal (cosetWeight_pos D r e k).le,
    ENNReal.toReal_inv, div_eq_mul_inv]

/-! ### Part 2: Smoothing-Parameter Coset-Mass Bounds via `BDDPrimalSmoothing` -/

/-- Scaled inverse-basis linear equivalence `x ↦ r⁻¹ • D.symm x` in `Arr n`. -/
def scaledChart (D : E n ≃L[ℝ] E n) {r : ℝ} (hr : 0 < r) : Arr n ≃L[ℝ] Arr n :=
  array (transform 1 zero_lt_one D (BDDBasisMetric.scale r⁻¹ (inv_pos.mpr hr)))

private theorem scaledChart_weight (D : E n ≃L[ℝ] E n) {r : ℝ} (hr : 0 < r) (k : IVec n) :
    BDDWrappedDensity.weight (matrix (scaledChart D hr)) var k =
      Real.exp (-π * (r ^ 2 * ‖freq D k‖ ^ 2)) := by
  unfold scaledChart
  rw [BDDMetricCoset.weight_eq 1 zero_lt_one D (BDDBasisMetric.scale r⁻¹ (inv_pos.mpr hr)) k]
  congr 2
  have hadj : ∀ u : E n,
      (BDDBasisMetric.scale r⁻¹ (inv_pos.mpr hr)).symm.toContinuousLinearMap.adjoint u = r • u := by
    intro u
    apply ext_inner_right ℝ; intro x
    rw [ContinuousLinearMap.adjoint_inner_left]
    change ⟪u, (r⁻¹)⁻¹ • x⟫_ℝ = ⟪r • u, x⟫_ℝ
    rw [inv_inv, real_inner_smul_right, real_inner_smul_left]
  rw [hadj, inv_one, one_smul, norm_smul, Real.norm_eq_abs, abs_of_pos hr, mul_pow]

private theorem scaledChart_mass (D : E n ≃L[ℝ] E n) {r : ℝ} (hr : 0 < r) (e : E n) :
    BDDPrimalAgreement.mass n (scaledChart D hr) var (coordShift 1 D (-e)) = cosetNormalizer D r e := by
  unfold BDDPrimalAgreement.mass cosetNormalizer
  rw [← (gridEquiv n).tsum_eq]
  apply tsum_congr; intro z
  apply congrArg ENNReal.ofReal; apply congrArg Real.exp
  let P := BDDBasisMetric.scale (n := n) r⁻¹ (inv_pos.mpr hr)
  let u : E n := (coords n).symm ((z : Arr n) + coordShift 1 D (-e))
  have h1 : (scaledChart D hr).symm ((z : Arr n) + coordShift 1 D (-e)) =
      coords n ((transform 1 zero_lt_one D P).symm u) := rfl
  have hphys : (transform 1 zero_lt_one D P).symm u = r⁻¹ • (D (ints (gridEquiv n z)) - e) := by
    rw [forward 1 zero_lt_one D P u, one_smul]
    have hu : D u = D (ints (gridEquiv n z)) - e := by
      simp only [u, map_add, coordShift, inv_one, one_smul, ContinuousLinearEquiv.symm_apply_apply,
        ContinuousLinearEquiv.apply_symm_apply, gridE, sub_eq_add_neg]
    rw [hu]; rfl
  change -(∑ i, (((scaledChart D hr).symm ((z : Arr n) + coordShift 1 D (-e))) i) ^ 2) / (2 * (var : ℝ)) = _
  rw [h1, show (∑ i, (coords n ((transform 1 zero_lt_one D P).symm u) i) ^ 2) =
      ‖(transform 1 zero_lt_one D P).symm u‖ ^ 2 by
        rw [PiLp.norm_sq_eq_of_L2]; simp only [Real.norm_eq_abs, sq_abs]; rfl]
  rw [hphys, norm_smul, Real.norm_eq_abs, abs_inv, abs_of_pos hr, mul_pow, inv_pow]
  change -_ / (2 * (1 / (2 * π))) = _
  field_simp [Real.pi_ne_zero, hr.ne']

private theorem scaledChart_smooth (D : E n ≃L[ℝ] E n) {r ε : ℝ} (hr : 0 < r)
    (smooth : SmoothingAt (lattice D) r ε) :
    Summable (BDDWrappedDensity.weight (matrix (scaledChart D hr)) var) ∧
    BDDWrappedDensity.tail (matrix (scaledChart D hr)) var ≤ ε := by
  classical
  let W := BDDWrappedDensity.weight (matrix (scaledChart D hr)) var
  let a := fun k : {y : E n // y ∈ lattice D ∧ y ≠ 0} => Real.exp (-π * (r ^ 2 * ‖k.val‖ ^ 2))
  let NZ : Set (IVec n) := {k | k ≠ 0}
  have eq (k : NZ) : W k.val = a (nonzeroEquiv D k) := scaledChart_weight D hr k.val
  have sums : Summable (W ∘ (Subtype.val : NZ → IVec n)) :=
    ((nonzeroEquiv D).summable_iff.mpr smooth.1).congr (fun k => (eq k).symm)
  have finite : NZᶜ.Finite := by
    have e : NZᶜ = {0} := by ext k; simp [NZ]
    rw [e]; exact Set.finite_singleton _
  refine ⟨sums.add_compl (finite.summable W), ?_⟩
  calc
    BDDWrappedDensity.tail _ var = ∑' i : NZ, W i.val := by
      rw [tsum_subtype]; apply tsum_congr; intro k
      by_cases h : k = 0 <;> simp [Set.indicator, NZ, h, W]
    _ = ∑' i, a i := (tsum_congr eq).trans ((nonzeroEquiv D).tsum_eq a)
    _ ≤ ε := smooth.2

/-- Monotonicity of the smoothing parameter: `r ≥ η_ε(L*)` and `s ≥ r` imply `s ≥ η_ε(L*)`. -/
theorem smoothingAt_mono (L : Set (E n)) {r s ε : ℝ} (hr : 0 ≤ r) (hrs : r ≤ s)
    (smooth : SmoothingAt L r ε) : SmoothingAt L s ε := by
  have hle : ∀ k : {y : E n // y ∈ L ∧ y ≠ 0},
      Real.exp (-π * (s ^ 2 * ‖k.val‖ ^ 2)) ≤ Real.exp (-π * (r ^ 2 * ‖k.val‖ ^ 2)) := fun k => by
    apply Real.exp_le_exp.mpr
    have hsq : r ^ 2 ≤ s ^ 2 := pow_le_pow_left₀ hr hrs 2
    have hmul : r ^ 2 * ‖k.val‖ ^ 2 ≤ s ^ 2 * ‖k.val‖ ^ 2 := mul_le_mul_of_nonneg_right hsq (sq_nonneg _)
    nlinarith [Real.pi_pos]
  have hsum := smooth.1.of_nonneg_of_le (fun _ => (Real.exp_pos _).le) hle
  exact ⟨hsum, (hsum.tsum_le_tsum hle smooth.1).trans smooth.2⟩

/-- Exact covolume scaling: `covol (scaledChart D hs) = (r / s)^n · covol (scaledChart D hr)`. -/
theorem covol_scaledChart (D : E n ≃L[ℝ] E n) {r s : ℝ} (hr : 0 < r) (hs : 0 < s) :
    (covol (scaledChart D hs)).toReal = (r / s) ^ n * (covol (scaledChart D hr)).toReal := by
  have hdet (ρ : ℝ) (hρ : 0 < ρ) :
      LinearMap.det (scaledChart D hρ).toLinearMap = ρ ^ n * LinearMap.det (array D.symm).toLinearMap := by
    have hcomp : (scaledChart D hρ).toLinearMap =
        (ρ • (LinearMap.id : Arr n →ₗ[ℝ] Arr n)).comp (array D.symm).toLinearMap := by
      apply LinearMap.ext; intro x; funext i
      change (coords n ((1 : ℝ)⁻¹ • D.symm ((ρ⁻¹)⁻¹ • (coords n).symm x))) i =
        ρ * (coords n (D.symm ((coords n).symm x))) i
      rw [inv_one, one_smul, inv_inv, map_smul, map_smul, Pi.smul_apply, smul_eq_mul]
    rw [hcomp, LinearMap.det_comp, LinearMap.det_smul, LinearMap.det_id, mul_one]
    simp [Arr, Module.finrank_fin_fun]
  have hdetD_ne : LinearMap.det (array D.symm).toLinearMap ≠ 0 :=
    (array D.symm).toLinearEquiv.isUnit_det'.ne_zero
  rw [covol, covol, ENNReal.toReal_ofReal (abs_nonneg _), ENNReal.toReal_ofReal (abs_nonneg _)]
  simp only [hdet s hs, hdet r hr, mul_inv, abs_mul, abs_inv, abs_of_pos (pow_pos hs n),
    abs_of_pos (pow_pos hr n), div_pow]
  field_simp [hs.ne', hr.ne']

theorem covol_scaledChart_pos (D : E n ≃L[ℝ] E n) {r : ℝ} (hr : 0 < r) :
    0 < (covol (scaledChart D hr)).toReal := by
  rw [covol, ENNReal.toReal_ofReal (abs_nonneg _)]
  exact abs_pos.mpr (inv_ne_zero (scaledChart D hr).toLinearEquiv.isUnit_det'.ne_zero)

/-- For every shift `e ∈ E n`, the normalized coset mass `covol(scaledChart D hr) · ρ_r(L* - e)`
lies in `[1 - ε, 1 + ε]`. -/
theorem cosetNormalizer_band (D : E n ≃L[ℝ] E n) {r ε : ℝ} (hr : 0 < r) (he1 : ε ≤ 1)
    (smooth : SmoothingAt (lattice D) r ε) (e : E n) :
    1 - ε ≤ (covol (scaledChart D hr)).toReal * (cosetNormalizer D r e).toReal ∧
    (covol (scaledChart D hr)).toReal * (cosetNormalizer D r e).toReal ≤ 1 + ε := by
  have ⟨hs, ht⟩ := scaledChart_smooth D hr smooth
  have hb := BDDPrimalSmoothing.smoothing n (scaledChart D hr) var var_ne hs (ht.trans he1)
    (coordShift 1 D (-e))
  rw [BDDMetricCoset.norm_const, scaledChart_mass D hr e, ENNReal.toReal_mul] at hb
  have hle := abs_le.mp (hb.trans ht)
  constructor <;> linarith [hle.1, hle.2]

theorem normalizer_band (D : E n ≃L[ℝ] E n) {s ε : ℝ} (hs : 0 < s) (he1 : ε ≤ 1)
    (smooth : SmoothingAt (lattice D) s ε) :
    1 - ε ≤ (covol (scaledChart D hs)).toReal * (BDDDGSFiber.normalizer D s).toReal ∧
    (covol (scaledChart D hs)).toReal * (BDDDGSFiber.normalizer D s).toReal ≤ 1 + ε := by
  have heq : cosetNormalizer D s 0 = BDDDGSFiber.normalizer D s := by
    unfold cosetNormalizer BDDDGSFiber.normalizer cosetWeight BDDDGSFiber.weight
    simp only [sub_zero]
  rw [← heq]
  exact cosetNormalizer_band D hs he1 smooth 0

/-! ### Part 3: Continuous Gaussian Perturbation & Exact Convolution Identity -/

/-- Variance parameter `t² / (2π)` for continuous Gaussian perturbation of parameter `t`. -/
def gaussVar (t : ℝ) : ℝ≥0 := ⟨t ^ 2 / (2 * π), by positivity⟩

theorem gaussVar_ne_zero {t : ℝ} (ht : 0 < t) : gaussVar t ≠ 0 := by
  rw [← NNReal.coe_ne_zero]; exact (show 0 < t ^ 2 / (2 * π) by positivity).ne'

/-- `n`-dimensional centered continuous Gaussian measure of parameter `t` on `Arr n`. -/
def contGauss (n : ℕ) (t : ℝ) : Measure (Arr n) :=
  Measure.pi fun _ : Fin n => gaussianReal 0 (gaussVar t)

instance contGauss_isProb (n : ℕ) (t : ℝ) : IsProbabilityMeasure (contGauss n t) := by
  unfold contGauss; infer_instance

/-- 1D Gaussian convolution identity:
`∫ exp(-π (v - x)² / r²) dN(0, t²/(2π))(x) = (r / s) · exp(-π v² / s²)` when `r² + t² = s²`. -/
private theorem gaussian_conv_1d {r t s : ℝ} (hr : 0 < r) (ht : 0 < t) (hs : 0 < s)
    (hsq : r ^ 2 + t ^ 2 = s ^ 2) (v : ℝ) :
    (∫ x : ℝ, Real.exp (-π * ((v - x) ^ 2 / r ^ 2)) ∂gaussianReal 0 (gaussVar t)) =
      (r / s) * Real.exp (-π * (v ^ 2 / s ^ 2)) := by
  have hne := gaussVar_ne_zero ht
  rw [integral_gaussianReal_eq_integral_smul hne]
  have hpdf : ∀ x : ℝ,
      gaussianPDFReal 0 (gaussVar t) x * Real.exp (-π * ((v - x) ^ 2 / r ^ 2)) =
      (1 / t) * Real.exp (-π * (v ^ 2 / s ^ 2)) *
        Real.exp (-(π * s ^ 2 / (r ^ 2 * t ^ 2)) * (x - (t ^ 2 / s ^ 2) * v) ^ 2) := fun x => by
    unfold gaussianPDFReal
    have h2pi : (2 * π * (gaussVar t : ℝ)) = t ^ 2 := by
      change 2 * π * (t ^ 2 / (2 * π)) = t ^ 2; field_simp [Real.pi_ne_zero]
    rw [h2pi, Real.sqrt_sq ht.le, sub_zero, one_div]
    rw [mul_assoc (t⁻¹), mul_assoc (t⁻¹), ← Real.exp_add, ← Real.exp_add]
    apply congrArg (fun a => t⁻¹ * Real.exp a)
    have hden : 2 * (gaussVar t : ℝ) = t ^ 2 / π := by
      change 2 * (t ^ 2 / (2 * π)) = t ^ 2 / π; field_simp [Real.pi_ne_zero]
    rw [hden]
    have hs2 : s ^ 2 ≠ 0 := pow_ne_zero 2 hs.ne'
    have hr2 : r ^ 2 ≠ 0 := pow_ne_zero 2 hr.ne'
    have ht2 : t ^ 2 ≠ 0 := pow_ne_zero 2 ht.ne'
    field_simp [hs2, hr2, ht2, Real.pi_ne_zero]
    rw [← hsq]; ring
  simp only [smul_eq_mul, hpdf]
  rw [integral_const_mul,
    integral_sub_right_eq_self (fun y => Real.exp (-(π * s ^ 2 / (r ^ 2 * t ^ 2)) * y ^ 2)) ((t ^ 2 / s ^ 2) * v)]
  have hg := integral_gaussian (π * s ^ 2 / (r ^ 2 * t ^ 2))
  simp only [neg_mul] at hg ⊢
  rw [hg]
  have hsqrt : Real.sqrt (π / (π * s ^ 2 / (r ^ 2 * t ^ 2))) = r * t / s := by
    have heq : π / (π * s ^ 2 / (r ^ 2 * t ^ 2)) = (r * t / s) ^ 2 := by
      field_simp [Real.pi_ne_zero, hr.ne', ht.ne', hs.ne']
    rw [heq, Real.sqrt_sq (by positivity)]
  rw [hsqrt]
  field_simp [ht.ne', hs.ne']

/-- Exact `n`-dimensional Gaussian convolution identity:
`∫ cosetWeight D r e k dγ_t(e) = (r / s)^n · BDDDGSFiber.weight D s k`. -/
theorem gaussian_conv_nd (D : E n ≃L[ℝ] E n) {r t s : ℝ} (hr : 0 < r) (ht : 0 < t) (hs : 0 < s)
    (hsq : r ^ 2 + t ^ 2 = s ^ 2) (k : IVec n) :
    (∫ e : Arr n, cosetWeight D r ((coords n).symm e) k ∂contGauss n t) =
      (r / s) ^ n * BDDDGSFiber.weight D s k := by
  let v : E n := D (ints k)
  have hfact : ∀ e : Arr n,
      cosetWeight D r ((coords n).symm e) k =
        ∏ i : Fin n, Real.exp (-π * ((v i - e i) ^ 2 / r ^ 2)) := fun e => by
    unfold cosetWeight
    have hnorm : ‖v - (coords n).symm e‖ ^ 2 = ∑ i : Fin n, (v i - e i) ^ 2 := by
      rw [PiLp.norm_sq_eq_of_L2]
      apply Finset.sum_congr rfl; intro i _
      simp only [Real.norm_eq_abs, sq_abs]
      rfl
    rw [show D (ints k) = v from rfl, hnorm, Finset.sum_div, Finset.mul_sum, Real.exp_sum]
  simp_rw [hfact]
  rw [contGauss,
    show (∫ e : Arr n, ∏ i : Fin n, Real.exp (-π * ((v i - e i) ^ 2 / r ^ 2)) ∂Measure.pi fun _ : Fin n => gaussianReal 0 (gaussVar t)) =
      ∏ i : Fin n, ∫ x : ℝ, Real.exp (-π * ((v i - x) ^ 2 / r ^ 2)) ∂gaussianReal 0 (gaussVar t) from
    MeasureTheory.integral_fintype_prod_eq_prod (μ := fun _ : Fin n => gaussianReal 0 (gaussVar t))
      (f := fun i x => Real.exp (-π * ((v i - x) ^ 2 / r ^ 2)))]
  simp_rw [gaussian_conv_1d hr ht hs hsq]
  rw [Finset.prod_mul_distrib, Finset.prod_const, Finset.card_univ, Fintype.card_fin]
  congr 1
  unfold BDDDGSFiber.weight
  have hnorm : ‖v‖ ^ 2 = ∑ i : Fin n, (v i) ^ 2 := by
    rw [PiLp.norm_sq_eq_of_L2]
    apply Finset.sum_congr rfl; intro i _
    simp only [Real.norm_eq_abs, sq_abs]
  rw [show D (ints k) = v from rfl, hnorm, Finset.sum_div, Finset.mul_sum, Real.exp_sum]

/-! ### Part 4: Remark 3 Simulator & Pointwise Ratio / Total-Variation Theorems -/

/-- The Remark 3 simulator output probability at lattice coordinate `k ∈ IVec n`:
draw continuous Gaussian `e ~ N(0, (s² - r²)/(2π) I_n)`, then draw `k` from the
fixed-width coset oracle `D_{L* - e, r}`. -/
def simProb (D : E n ≃L[ℝ] E n) (r s : ℝ) (hr : 0 < r) (k : IVec n) : ℝ :=
  ∫ e : Arr n, (cosetLaw D r hr ((coords n).symm e) k).toReal ∂contGauss n (Real.sqrt (s ^ 2 - r ^ 2))

private theorem cosetWeight_measurable (D : E n ≃L[ℝ] E n) (r : ℝ) (k : IVec n) :
    Measurable fun e : Arr n => cosetWeight D r ((coords n).symm e) k := by
  unfold cosetWeight
  have hc : Continuous fun e : Arr n => Real.exp (-π * (‖D (ints k) - (coords n).symm e‖ ^ 2 / r ^ 2)) := by
    fun_prop
  exact hc.measurable

private theorem cosetNormalizer_measurable (D : E n ≃L[ℝ] E n) (r : ℝ) :
    Measurable fun e : Arr n => cosetNormalizer D r ((coords n).symm e) := by
  have heq : (fun e : Arr n => cosetNormalizer D r ((coords n).symm e)) =
      fun e => ⨆ S : Finset (IVec n), ∑ k ∈ S, ENNReal.ofReal (cosetWeight D r ((coords n).symm e) k) :=
    funext fun e => ENNReal.tsum_eq_iSup_sum
  rw [heq]
  exact Measurable.iSup fun S => Finset.measurable_sum S fun k _ =>
    ENNReal.measurable_ofReal.comp (cosetWeight_measurable D r k)

private theorem cosetLaw_measurable (D : E n ≃L[ℝ] E n) (r : ℝ) (hr : 0 < r) (k : IVec n) :
    Measurable fun e : Arr n => (cosetLaw D r hr ((coords n).symm e) k).toReal := by
  have hm : Measurable fun e : Arr n => cosetLaw D r hr ((coords n).symm e) k :=
    (ENNReal.measurable_ofReal.comp (cosetWeight_measurable D r k)).mul
      (cosetNormalizer_measurable D r).inv
  exact ENNReal.measurable_toReal.comp hm

private theorem cosetLaw_integrable (D : E n ≃L[ℝ] E n) (r t : ℝ) (hr : 0 < r) (k : IVec n) :
    Integrable (fun e : Arr n => (cosetLaw D r hr ((coords n).symm e) k).toReal) (contGauss n t) := by
  refine (integrable_const (1 : ℝ)).mono' (cosetLaw_measurable D r hr k).aestronglyMeasurable
    (Filter.Eventually.of_forall fun e => ?_)
  rw [Real.norm_eq_abs, abs_of_nonneg ENNReal.toReal_nonneg]
  exact ENNReal.toReal_le_of_le_ofReal zero_le_one (by simpa using PMF.coe_le_one _ k)

private theorem cosetWeight_integrable (D : E n ≃L[ℝ] E n) (r t : ℝ) (k : IVec n) :
    Integrable (fun e : Arr n => cosetWeight D r ((coords n).symm e) k) (contGauss n t) := by
  refine (integrable_const (1 : ℝ)).mono' (cosetWeight_measurable D r k).aestronglyMeasurable
    (Filter.Eventually.of_forall fun e => ?_)
  rw [Real.norm_eq_abs, abs_of_nonneg (cosetWeight_pos D r _ k).le]
  exact Real.exp_le_one_iff.mpr (mul_nonpos_of_nonpos_of_nonneg (neg_nonpos.mpr Real.pi_pos.le)
    (div_nonneg (sq_nonneg _) (sq_nonneg _)))

theorem simProb_nonneg (D : E n ≃L[ℝ] E n) (r s : ℝ) (hr : 0 < r) (k : IVec n) :
    0 ≤ simProb D r s hr k :=
  integral_nonneg fun _ => ENNReal.toReal_nonneg

theorem simProb_hasSum_one (D : E n ≃L[ℝ] E n) (r s : ℝ) (hr : 0 < r) :
    HasSum (fun k : IVec n => ENNReal.ofReal (simProb D r s hr k)) 1 := by
  let μ := contGauss n (Real.sqrt (s ^ 2 - r ^ 2))
  have h1 : ∀ k : IVec n,
      ENNReal.ofReal (simProb D r s hr k) =
        ∫⁻ e : Arr n, cosetLaw D r hr ((coords n).symm e) k ∂μ := fun k => by
    unfold simProb
    rw [ofReal_integral_eq_lintegral_ofReal (cosetLaw_integrable D r _ hr k)
      (Filter.Eventually.of_forall fun _ => ENNReal.toReal_nonneg)]
    apply lintegral_congr; intro e
    exact ENNReal.ofReal_toReal (PMF.apply_ne_top _ k)
  have hsum : (∑' k : IVec n, ENNReal.ofReal (simProb D r s hr k)) = 1 := by
    simp_rw [h1]
    have hmeas : ∀ k : IVec n, Measurable fun e : Arr n => cosetLaw D r hr ((coords n).symm e) k := fun k =>
      (ENNReal.measurable_ofReal.comp (cosetWeight_measurable D r k)).mul (cosetNormalizer_measurable D r).inv
    rw [← lintegral_tsum (fun k => (hmeas k).aemeasurable)]
    have hone : (fun e : Arr n => ∑' k : IVec n, cosetLaw D r hr ((coords n).symm e) k) = fun _ => 1 := by
      funext e; exact PMF.tsum_coe _
    rw [hone, lintegral_const, measure_univ, one_mul]
  rw [← hsum]
  exact ENNReal.summable.hasSum

/-- Exact PMF on `IVec n` induced by the Remark 3 fixed-width coset simulator
for target width `s > r`. -/
def simPMF (D : E n ≃L[ℝ] E n) (r s : ℝ) (hr : 0 < r) : PMF (IVec n) :=
  ⟨fun k => ENNReal.ofReal (simProb D r s hr k), simProb_hasSum_one D r s hr⟩

/-- Unified Remark 3 simulator for any `s ≥ r`: returns `D_{L*, r}` directly when
`s = r` (zero TV loss) and `e + D_{L* - e, r}` when `s > r`. -/
def simAt (D : E n ≃L[ℝ] E n) (r s : ℝ) (hr : 0 < r) : PMF (IVec n) :=
  if s ≤ r then BDDDGSFiber.law D r hr else simPMF D r s hr

/-- **Exact pointwise likelihood-ratio sandwich (Peikert [Pei10, Theorem 3.1]):**
When `r ≥ η_ε(L*)` (`0 ≤ ε < 1`) and `s > r`, every lattice point `k ∈ ℤ^n` satisfies
`((1 - ε)/(1 + ε)) · D_{L*, s}(k) ≤ sim(k) ≤ ((1 + ε)/(1 - ε)) · D_{L*, s}(k)`. -/
theorem remark3_pointwise_ratio (D : E n ≃L[ℝ] E n) {r s ε : ℝ} (hr : 0 < r) (hrs : r < s)
    (he : 0 ≤ ε) (he1 : ε < 1) (smooth : SmoothingAt (lattice D) r ε) (k : IVec n) :
    ((1 - ε) / (1 + ε)) * (BDDDGSFiber.law D s (hr.trans hrs) k).toReal ≤ simProb D r s hr k ∧
    simProb D r s hr k ≤ ((1 + ε) / (1 - ε)) * (BDDDGSFiber.law D s (hr.trans hrs) k).toReal := by
  have hs : 0 < s := hr.trans hrs
  have ht2 : 0 < s ^ 2 - r ^ 2 := sub_pos.mpr (pow_lt_pow_left₀ hrs hr.le (by decide))
  set t := Real.sqrt (s ^ 2 - r ^ 2)
  have ht : 0 < t := Real.sqrt_pos.mpr ht2
  have hsq : r ^ 2 + t ^ 2 = s ^ 2 := by rw [Real.sq_sqrt ht2.le]; ring
  have hcr : 0 < (covol (scaledChart D hr)).toReal := covol_scaledChart_pos D hr
  have hcs : 0 < (covol (scaledChart D hs)).toReal := covol_scaledChart_pos D hs
  have h1me : 0 < 1 - ε := sub_pos.mpr he1
  have h1pe : 0 < 1 + ε := by linarith
  have hsmooth_s : SmoothingAt (lattice D) s ε := smoothingAt_mono (lattice D) hr.le hrs.le smooth
  have ⟨hs_lo, hs_hi⟩ := normalizer_band D hs he1.le hsmooth_s
  have hZs_pos : 0 < (BDDDGSFiber.normalizer D s).toReal :=
    pos_of_mul_pos_right (lt_of_lt_of_le h1me hs_lo) hcs.le
  have hconv := gaussian_conv_nd D hr ht hs hsq k
  have hlaw : (BDDDGSFiber.law D s hs k).toReal =
      BDDDGSFiber.weight D s k / (BDDDGSFiber.normalizer D s).toReal := by
    rw [BDDDGSFiber.law_apply, ENNReal.toReal_mul,
      ENNReal.toReal_ofReal (show 0 ≤ BDDDGSFiber.weight D s k from (Real.exp_pos _).le),
      ENNReal.toReal_inv, div_eq_mul_inv]
  have hcovol := covol_scaledChart D hr hs
  have he_inv : ∀ e : Arr n,
      (covol (scaledChart D hr)).toReal / (1 + ε) ≤ ((cosetNormalizer D r ((coords n).symm e)).toReal)⁻¹ ∧
      ((cosetNormalizer D r ((coords n).symm e)).toReal)⁻¹ ≤ (covol (scaledChart D hr)).toReal / (1 - ε) := by
    intro e
    have ⟨hlo, hhi⟩ := cosetNormalizer_band D hr he1.le smooth ((coords n).symm e)
    have hZ_pos : 0 < (cosetNormalizer D r ((coords n).symm e)).toReal :=
      pos_of_mul_pos_right (lt_of_lt_of_le h1me hlo) hcr.le
    constructor
    · rw [← one_div, div_le_div_iff₀ h1pe hZ_pos, one_mul]
      exact hhi
    · rw [← one_div, div_le_div_iff₀ hZ_pos h1me, one_mul]
      exact hlo
  have hlow_int :
      ((covol (scaledChart D hr)).toReal / (1 + ε)) *
        (∫ e : Arr n, cosetWeight D r ((coords n).symm e) k ∂contGauss n t) ≤ simProb D r s hr k := by
    change _ ≤ ∫ e : Arr n, (cosetLaw D r hr ((coords n).symm e) k).toReal ∂contGauss n t
    rw [← integral_const_mul]
    apply integral_mono ((cosetWeight_integrable D r t k).const_mul _) (cosetLaw_integrable D r t hr k)
    intro e; dsimp only
    rw [cosetLaw_toReal, div_eq_inv_mul (cosetWeight D r ((coords n).symm e) k)]
    exact mul_le_mul_of_nonneg_right (he_inv e).1 (cosetWeight_pos D r _ k).le
  have hhi_int :
      simProb D r s hr k ≤
        ((covol (scaledChart D hr)).toReal / (1 - ε)) *
          (∫ e : Arr n, cosetWeight D r ((coords n).symm e) k ∂contGauss n t) := by
    change (∫ e : Arr n, (cosetLaw D r hr ((coords n).symm e) k).toReal ∂contGauss n t) ≤ _
    rw [← integral_const_mul]
    apply integral_mono (cosetLaw_integrable D r t hr k) ((cosetWeight_integrable D r t k).const_mul _)
    intro e; dsimp only
    rw [cosetLaw_toReal, div_eq_inv_mul (cosetWeight D r ((coords n).symm e) k)]
    exact mul_le_mul_of_nonneg_right (he_inv e).2 (cosetWeight_pos D r _ k).le
  rw [hconv] at hlow_int hhi_int
  have hw_pos : 0 < BDDDGSFiber.weight D s k := Real.exp_pos _
  constructor
  · refine le_trans ?_ hlow_int
    rw [hlaw]
    have h1 : (covol (scaledChart D hs)).toReal / (1 + ε) * BDDDGSFiber.weight D s k =
        (covol (scaledChart D hr)).toReal / (1 + ε) * ((r / s) ^ n * BDDDGSFiber.weight D s k) := by
      rw [hcovol]; ring
    rw [← h1]
    have h2 : (1 - ε) / (BDDDGSFiber.normalizer D s).toReal ≤ (covol (scaledChart D hs)).toReal :=
      (div_le_iff₀ hZs_pos).mpr (by simpa [mul_comm] using hs_lo)
    have h3 : (1 - ε) / (1 + ε) * (BDDDGSFiber.weight D s k / (BDDDGSFiber.normalizer D s).toReal) =
        ((1 - ε) / (BDDDGSFiber.normalizer D s).toReal) / (1 + ε) * BDDDGSFiber.weight D s k := by ring
    rw [h3]
    exact mul_le_mul_of_nonneg_right (div_le_div_of_nonneg_right h2 h1pe.le) hw_pos.le
  · refine le_trans hhi_int ?_
    rw [hlaw]
    have h1 : (covol (scaledChart D hs)).toReal / (1 - ε) * BDDDGSFiber.weight D s k =
        (covol (scaledChart D hr)).toReal / (1 - ε) * ((r / s) ^ n * BDDDGSFiber.weight D s k) := by
      rw [hcovol]; ring
    rw [← h1]
    have h2 : (covol (scaledChart D hs)).toReal ≤ (1 + ε) / (BDDDGSFiber.normalizer D s).toReal :=
      (le_div_iff₀ hZs_pos).mpr (by simpa [mul_comm] using hs_hi)
    have h3 : (1 + ε) / (1 - ε) * (BDDDGSFiber.weight D s k / (BDDDGSFiber.normalizer D s).toReal) =
        ((1 + ε) / (BDDDGSFiber.normalizer D s).toReal) / (1 - ε) * BDDDGSFiber.weight D s k := by ring
    rw [h3]
    exact mul_le_mul_of_nonneg_right (div_le_div_of_nonneg_right h2 h1me.le) hw_pos.le

/-- Generic discrete TV bound from a pointwise lower-ratio `c · Q(x) ≤ P(x)` with `0 ≤ c ≤ 1`. -/
theorem pmf_tv_of_lower_ratio {α : Type*} [MeasurableSpace α] [DiscreteMeasurableSpace α]
    (P Q : PMF α) {c : ℝ} (hc0 : 0 ≤ c) (hc1 : c ≤ 1)
    (hlow : ∀ x, c * (Q x).toReal ≤ (P x).toReal) (E : Set α) :
    |P.toMeasure.real E - Q.toMeasure.real E| ≤ 1 - c := by
  have hsum (R : PMF α) (S : Set α) : R.toMeasure.real S = ∑' x : α, S.indicator (fun y => (R y).toReal) x := by
    rw [measureReal_def, PMF.toMeasure_apply _ MeasurableSet.of_discrete]
    have hsumm : Summable fun x : α => S.indicator (fun y => (R y).toReal) x := by
      have hR : Summable fun x : α => (R x).toReal :=
        ENNReal.summable_toReal (by rw [PMF.tsum_coe]; exact ENNReal.one_ne_top)
      exact hR.indicator S
    have hts : (∑' x : α, S.indicator R x) = ENNReal.ofReal (∑' x : α, S.indicator (fun y => (R y).toReal) x) := by
      rw [ENNReal.ofReal_tsum_of_nonneg (fun x => Set.indicator_nonneg (fun _ _ => ENNReal.toReal_nonneg) x) hsumm]
      apply tsum_congr; intro x
      by_cases hx : x ∈ S
      · simp [hx, ENNReal.ofReal_toReal (PMF.apply_ne_top R x)]
      · simp [hx]
    rw [hts, ENNReal.toReal_ofReal (tsum_nonneg fun x => Set.indicator_nonneg (fun _ _ => ENNReal.toReal_nonneg) x)]
  have hle_set (S : Set α) : c * Q.toMeasure.real S ≤ P.toMeasure.real S := by
    rw [hsum P S, hsum Q S, ← tsum_mul_left]
    have hP : Summable fun x : α => S.indicator (fun y => (P y).toReal) x :=
      (ENNReal.summable_toReal (by rw [PMF.tsum_coe]; exact ENNReal.one_ne_top)).indicator S
    have hQ : Summable fun x : α => c * S.indicator (fun y => (Q y).toReal) x :=
      ((ENNReal.summable_toReal (by rw [PMF.tsum_coe]; exact ENNReal.one_ne_top)).indicator S).mul_left c
    refine hQ.tsum_le_tsum (fun x => ?_) hP
    by_cases hx : x ∈ S
    · simp only [Set.indicator_of_mem hx]; exact hlow x
    · simp only [Set.indicator_of_notMem hx, mul_zero, le_refl]
  have hcompl (R : PMF α) : R.toMeasure.real E + R.toMeasure.real Eᶜ = 1 := by
    have := measureReal_compl (μ := R.toMeasure) (s := E) MeasurableSet.of_discrete
    simp only [probReal_univ] at this; linarith
  have hE := hle_set E
  have hEc := hle_set Eᶜ
  have hQ0 : 0 ≤ Q.toMeasure.real E := measureReal_nonneg
  have hQ1 : Q.toMeasure.real E ≤ 1 := measureReal_le_one
  rw [abs_le]
  constructor
  · nlinarith [mul_nonneg hQ0 (sub_nonneg.mpr hc1), mul_nonneg (sub_nonneg.mpr hQ1) (sub_nonneg.mpr hc1)]
  · nlinarith [hcompl P, hcompl Q, mul_nonneg hQ0 (sub_nonneg.mpr hc1)]

/-- **Remark 3 (Single Sample — Sharp `2ε/(1+ε)` and Printed `8ε` Bounds):**
For any width `s ≥ r` with `r ≥ η_ε(L*)` (`0 ≤ ε < 1`), the fixed-width coset
simulator `simAt D r s hr` matches `D_{L*, s}` up to statistical distance
`2ε / (1 + ε) ≤ 2ε ≤ 8ε` on every event `E ⊆ ℤ^n`. -/
theorem remark3_single_tv (D : E n ≃L[ℝ] E n) {r s ε : ℝ} (hr : 0 < r) (hrs : r ≤ s)
    (he : 0 ≤ ε) (he1 : ε < 1) (smooth : SmoothingAt (lattice D) r ε) (E : Set (IVec n)) :
    |(simAt D r s hr).toMeasure.real E - (BDDDGSFiber.law D s (hr.trans_le hrs)).toMeasure.real E| ≤
      2 * ε / (1 + ε) := by
  unfold simAt
  by_cases hle : s ≤ r
  · have hEq : s = r := le_antisymm hle hrs
    subst hEq
    simp only [le_refl, ↓reduceIte, sub_self, abs_zero]
    positivity
  · rw [if_neg hle]
    have hlt : r < s := lt_of_not_ge hle
    have h1pe : 0 < 1 + ε := by linarith
    have hc0 : 0 ≤ (1 - ε) / (1 + ε) := div_nonneg (sub_pos.mpr he1).le h1pe.le
    have hc1 : (1 - ε) / (1 + ε) ≤ 1 := (div_le_one h1pe).mpr (by linarith)
    have hlow : ∀ k : IVec n,
        ((1 - ε) / (1 + ε)) * (BDDDGSFiber.law D s (hr.trans_le hrs) k).toReal ≤
          (simPMF D r s hr k).toReal := fun k => by
      change _ ≤ (ENNReal.ofReal (simProb D r s hr k)).toReal
      rw [ENNReal.toReal_ofReal (simProb_nonneg D r s hr k)]
      exact (remark3_pointwise_ratio D hr hlt he he1 smooth k).1
    have htv := pmf_tv_of_lower_ratio (simPMF D r s hr) (BDDDGSFiber.law D s (hr.trans_le hrs)) hc0 hc1 hlow E
    have hsub : 1 - (1 - ε) / (1 + ε) = 2 * ε / (1 + ε) := by field_simp [h1pe.ne']; ring
    rwa [hsub] at htv

/-- Printed `8ε` form of Remark 3 (`2ε / (1 + ε) ≤ 2ε ≤ 8ε`). -/
theorem remark3_single_8eps (D : E n ≃L[ℝ] E n) {r s ε : ℝ} (hr : 0 < r) (hrs : r ≤ s)
    (he : 0 ≤ ε) (he1 : ε < 1) (smooth : SmoothingAt (lattice D) r ε) (E : Set (IVec n)) :
    |(simAt D r s hr).toMeasure.real E - (BDDDGSFiber.law D s (hr.trans_le hrs)).toMeasure.real E| ≤
      8 * ε := by
  have h1 := remark3_single_tv D hr hrs he he1 smooth E
  have h2 : 2 * ε / (1 + ε) ≤ 2 * ε := div_le_self (by linarith) (by linarith)
  linarith

/-! ### Part 5: Adaptive Variable-Width Oracle Composition (`BDDwDGS`) -/

/-- An adaptive oracle algorithm querying a variable-width DGS oracle on
`L* = Dℤ^n` with adaptively chosen widths `s ≥ r`, returning a value in `α`. -/
inductive AdaptiveDGS (n : ℕ) (r : ℝ) (α : Type) where
  | ret (a : α) : AdaptiveDGS n r α
  | ask (s : ℝ) (hs : r ≤ s) (k : IVec n → AdaptiveDGS n r α) : AdaptiveDGS n r α

/-- Maximum number of DGS queries along any execution path. -/
def AdaptiveDGS.queries {r : ℝ} {α : Type} : AdaptiveDGS n r α → ℕ
  | .ret _ => 0
  | .ask _ _ k => 1 + ⨆ v : IVec n, (k v).queries

/-- Depth-boundedness predicate (avoids unbounded `iSup` reasoning). -/
def AdaptiveDGS.Within {r : ℝ} {α : Type} : AdaptiveDGS n r α → ℕ → Prop
  | .ret _, _ => True
  | .ask _ _ _, 0 => False
  | .ask _ _ k, q + 1 => ∀ v, (k v).Within q

/-- Run an adaptive DGS algorithm against any width-indexed oracle `O`. -/
def AdaptiveDGS.run {r : ℝ} {α : Type}
    (O : ∀ s : ℝ, r ≤ s → PMF (IVec n)) : AdaptiveDGS n r α → PMF α
  | .ret a => PMF.pure a
  | .ask s hs k => (O s hs).bind fun v => (k v).run O

private theorem pmf_bind_tv {β α : Type*} [MeasurableSpace β] [DiscreteMeasurableSpace β]
    [MeasurableSpace α] [DiscreteMeasurableSpace α] (P Q : PMF β) (f g : β → PMF α)
    {δ₁ δ₂ : ℝ} (_hδ₁ : 0 ≤ δ₁) (_hδ₂ : 0 ≤ δ₂)
    (hPQ : ∀ E : Set β, |P.toMeasure.real E - Q.toMeasure.real E| ≤ δ₁)
    (hfg : ∀ x (E : Set α), |(f x).toMeasure.real E - (g x).toMeasure.real E| ≤ δ₂)
    (E : Set α) :
    |(P.bind f).toMeasure.real E - (Q.bind g).toMeasure.real E| ≤ δ₁ + δ₂ := by
  have hbind_eq (R : PMF β) (h : β → PMF α) :
      (R.bind h).toMeasure.real E = ∑' x : β, (R x).toReal * (h x).toMeasure.real E := by
    have h1 : (R.bind h).toMeasure E = ∑' x : β, R x * (h x).toMeasure E := by
      rw [PMF.toMeasure_apply _ MeasurableSet.of_discrete]
      have hs : (∑' a : α, E.indicator (R.bind h) a) =
          ∑' x : β, R x * ∑' a : α, E.indicator (h x) a := by
        calc
          ∑' a : α, E.indicator (R.bind h) a
              = ∑' a : α, ∑' x : β, R x * E.indicator (h x) a := by
                apply tsum_congr; intro a
                by_cases ha : a ∈ E
                · simp [ha, PMF.bind_apply]
                · simp [ha]
          _ = ∑' x : β, ∑' a : α, R x * E.indicator (h x) a := ENNReal.tsum_comm
          _ = ∑' x : β, R x * ∑' a : α, E.indicator (h x) a := by
                apply tsum_congr; intro x; exact ENNReal.tsum_mul_left
      simpa only [PMF.toMeasure_apply _ MeasurableSet.of_discrete] using hs
    rw [measureReal_def, h1]
    have hsumm : Summable fun x : β => (R x).toReal * (h x).toMeasure.real E := by
      have hR : Summable fun x : β => (R x).toReal :=
        ENNReal.summable_toReal (by rw [PMF.tsum_coe]; exact ENNReal.one_ne_top)
      refine hR.of_nonneg_of_le (fun x => mul_nonneg ENNReal.toReal_nonneg measureReal_nonneg) fun x => ?_
      simpa using mul_le_mul_of_nonneg_left (measureReal_le_one (μ := (h x).toMeasure) (s := E)) ENNReal.toReal_nonneg
    have hts : (∑' x : β, R x * (h x).toMeasure E) =
        ENNReal.ofReal (∑' x : β, (R x).toReal * (h x).toMeasure.real E) := by
      rw [ENNReal.ofReal_tsum_of_nonneg (fun x => mul_nonneg ENNReal.toReal_nonneg measureReal_nonneg) hsumm]
      apply tsum_congr; intro x
      rw [measureReal_def, ENNReal.ofReal_mul ENNReal.toReal_nonneg,
        ENNReal.ofReal_toReal (PMF.apply_ne_top R x),
        ENNReal.ofReal_toReal (measure_ne_top _ E)]
    rw [hts, ENNReal.toReal_ofReal (tsum_nonneg fun x => mul_nonneg ENNReal.toReal_nonneg measureReal_nonneg)]
  -- Triangle inequality: |(P.bind f) - (Q.bind g)| ≤ |(P.bind f) - (Q.bind f)| + |(Q.bind f) - (Q.bind g)|
  have hstep2 : |(Q.bind f).toMeasure.real E - (Q.bind g).toMeasure.real E| ≤ δ₂ := by
    rw [hbind_eq Q f, hbind_eq Q g]
    have hQsum : Summable fun x : β => (Q x).toReal :=
      ENNReal.summable_toReal (by rw [PMF.tsum_coe]; exact ENNReal.one_ne_top)
    have hsf : Summable fun x : β => (Q x).toReal * (f x).toMeasure.real E :=
      hQsum.of_nonneg_of_le (fun x => mul_nonneg ENNReal.toReal_nonneg measureReal_nonneg)
        (fun x => by simpa using mul_le_mul_of_nonneg_left (measureReal_le_one (μ := (f x).toMeasure) (s := E)) ENNReal.toReal_nonneg)
    have hsg : Summable fun x : β => (Q x).toReal * (g x).toMeasure.real E :=
      hQsum.of_nonneg_of_le (fun x => mul_nonneg ENNReal.toReal_nonneg measureReal_nonneg)
        (fun x => by simpa using mul_le_mul_of_nonneg_left (measureReal_le_one (μ := (g x).toMeasure) (s := E)) ENNReal.toReal_nonneg)
    have hQone : ∑' x : β, (Q x).toReal = 1 := by
      have hts : (∑' x : β, Q x) = ENNReal.ofReal (∑' x : β, (Q x).toReal) := by
        rw [ENNReal.ofReal_tsum_of_nonneg (fun _ => ENNReal.toReal_nonneg) hQsum]
        exact tsum_congr fun x => (ENNReal.ofReal_toReal (PMF.apply_ne_top Q x)).symm
      have h1 : ENNReal.ofReal (∑' x : β, (Q x).toReal) = 1 := hts.symm.trans (PMF.tsum_coe Q)
      have h2 := congrArg ENNReal.toReal h1
      rwa [ENNReal.toReal_ofReal (tsum_nonneg fun _ => ENNReal.toReal_nonneg), ENNReal.toReal_one] at h2
    rw [← hsf.tsum_sub hsg, abs_le]
    constructor
    · have hlo : ∑' x : β, -((Q x).toReal * δ₂) = -δ₂ := by
        rw [tsum_neg, tsum_mul_right, hQone, one_mul]
      rw [← hlo]
      refine (hQsum.mul_right δ₂).neg.tsum_le_tsum (fun x => ?_) (hsf.sub hsg)
      have hb := (abs_le.mp (hfg x E)).1
      nlinarith [ENNReal.toReal_nonneg (a := Q x)]
    · have hhi : ∑' x : β, (Q x).toReal * δ₂ = δ₂ := by
        rw [tsum_mul_right, hQone, one_mul]
      rw [← hhi]
      refine (hsf.sub hsg).tsum_le_tsum (fun x => ?_) (hQsum.mul_right δ₂)
      have hb := (abs_le.mp (hfg x E)).2
      nlinarith [ENNReal.toReal_nonneg (a := Q x)]
  -- Step 1: |∑ (P x - Q x) · φ(x)| ≤ TV(P, Q) ≤ δ₁ for any φ : β → [0, 1]
  have hstep1 : |(P.bind f).toMeasure.real E - (Q.bind f).toMeasure.real E| ≤ δ₁ := by
    rw [hbind_eq P f, hbind_eq Q f]
    let φ : β → ℝ := fun x => (f x).toMeasure.real E
    have hφ0 (x : β) : 0 ≤ φ x := measureReal_nonneg
    have hφ1 (x : β) : φ x ≤ 1 := measureReal_le_one
    have hPsum : Summable fun x : β => (P x).toReal :=
      ENNReal.summable_toReal (by rw [PMF.tsum_coe]; exact ENNReal.one_ne_top)
    have hQsum : Summable fun x : β => (Q x).toReal :=
      ENNReal.summable_toReal (by rw [PMF.tsum_coe]; exact ENNReal.one_ne_top)
    have hPf : Summable fun x : β => (P x).toReal * φ x :=
      hPsum.of_nonneg_of_le (fun x => mul_nonneg ENNReal.toReal_nonneg (hφ0 x))
        (fun x => by simpa using mul_le_mul_of_nonneg_left (hφ1 x) ENNReal.toReal_nonneg)
    have hQf : Summable fun x : β => (Q x).toReal * φ x :=
      hQsum.of_nonneg_of_le (fun x => mul_nonneg ENNReal.toReal_nonneg (hφ0 x))
        (fun x => by simpa using mul_le_mul_of_nonneg_left (hφ1 x) ENNReal.toReal_nonneg)
    let Spos : Set β := {x | (Q x).toReal ≤ (P x).toReal}
    let Sneg : Set β := {x | (P x).toReal < (Q x).toReal}
    have hind (R : PMF β) (S : Set β) :
        R.toMeasure.real S = ∑' x : β, S.indicator (fun y => (R y).toReal) x := by
      rw [measureReal_def, PMF.toMeasure_apply _ MeasurableSet.of_discrete]
      have hsm : Summable fun x => S.indicator (fun y => (R y).toReal) x :=
        (ENNReal.summable_toReal (by rw [PMF.tsum_coe]; exact ENNReal.one_ne_top)).indicator S
      have hts : (∑' x, S.indicator R x) = ENNReal.ofReal (∑' x, S.indicator (fun y => (R y).toReal) x) := by
        rw [ENNReal.ofReal_tsum_of_nonneg (fun x => Set.indicator_nonneg (fun _ _ => ENNReal.toReal_nonneg) x) hsm]
        apply tsum_congr; intro x
        by_cases hx : x ∈ S <;> simp [hx, ENNReal.ofReal_toReal (PMF.apply_ne_top R x)]
      rw [hts, ENNReal.toReal_ofReal (tsum_nonneg fun x => Set.indicator_nonneg (fun _ _ => ENNReal.toReal_nonneg) x)]
    rw [← hPf.tsum_sub hQf, abs_le]
    constructor
    · -- Lower bound: -δ₁ ≤ ∑ (P x - Q x) φ x
      have hneg := (abs_le.mp (hPQ Sneg)).1
      rw [hind P Sneg, hind Q Sneg, ← (hPsum.indicator Sneg).tsum_sub (hQsum.indicator Sneg)] at hneg
      refine hneg.trans ?_
      refine ((hPsum.indicator Sneg).sub (hQsum.indicator Sneg)).tsum_le_tsum (fun x => ?_) (hPf.sub hQf)
      by_cases hx : x ∈ Sneg
      · simp only [Set.indicator_of_mem hx, ← sub_mul]
        have hlt : (P x).toReal - (Q x).toReal < 0 := sub_neg.mpr hx
        nlinarith [hφ0 x, hφ1 x]
      · simp only [Set.indicator_of_notMem hx, sub_self, ← sub_mul]
        have hge : 0 ≤ (P x).toReal - (Q x).toReal := sub_nonneg.mpr (not_lt.mp hx)
        exact mul_nonneg hge (hφ0 x)
    · -- Upper bound: ∑ (P x - Q x) φ x ≤ δ₁
      have hpos := (abs_le.mp (hPQ Spos)).2
      rw [hind P Spos, hind Q Spos, ← (hPsum.indicator Spos).tsum_sub (hQsum.indicator Spos)] at hpos
      refine le_trans ?_ hpos
      refine (hPf.sub hQf).tsum_le_tsum (fun x => ?_) ((hPsum.indicator Spos).sub (hQsum.indicator Spos))
      by_cases hx : x ∈ Spos
      · simp only [Set.indicator_of_mem hx, ← sub_mul]
        have hge : 0 ≤ (P x).toReal - (Q x).toReal := sub_nonneg.mpr hx
        nlinarith [hφ0 x, hφ1 x]
      · simp only [Set.indicator_of_notMem hx, sub_self, ← sub_mul]
        have hlt : (P x).toReal - (Q x).toReal ≤ 0 := sub_nonpos.mpr (le_of_not_ge hx)
        exact mul_nonpos_of_nonpos_of_nonneg hlt (hφ0 x)
  calc
    |(P.bind f).toMeasure.real E - (Q.bind g).toMeasure.real E|
        = |((P.bind f).toMeasure.real E - (Q.bind f).toMeasure.real E) +
           ((Q.bind f).toMeasure.real E - (Q.bind g).toMeasure.real E)| := by ring_nf
    _ ≤ |(P.bind f).toMeasure.real E - (Q.bind f).toMeasure.real E| +
        |(Q.bind f).toMeasure.real E - (Q.bind g).toMeasure.real E| := abs_add_le _ _
    _ ≤ δ₁ + δ₂ := add_le_add hstep1 hstep2

/-- **Remark 3 (Adaptive Variable-Width `BDDwDGS` Composition):**
Any adaptive algorithm `A` making at most `N` variable-width DGS queries `s_j ≥ r`
(Definition 25) has its output event probability shifted by at most
`N · (2ε / (1 + ε)) ≤ 8 N ε` when the variable-width oracle `D_{L*, s}` is replaced
by the fixed-width coset simulator `simAt D r s hr` (`e + D_{L* - e, r}`). -/
theorem remark3_adaptive_oracle {α : Type} [MeasurableSpace α] [DiscreteMeasurableSpace α]
    (D : E n ≃L[ℝ] E n) {r ε : ℝ} (hr : 0 < r)
    (he : 0 ≤ ε) (he1 : ε < 1) (smooth : SmoothingAt (lattice D) r ε)
    (A : AdaptiveDGS n r α) (N : ℕ) (hN : A.Within N) (E : Set α) :
    |(A.run (fun s _ => simAt D r s hr)).toMeasure.real E -
     (A.run (fun s hs => BDDDGSFiber.law D s (hr.trans_le hs))).toMeasure.real E| ≤
      (N : ℝ) * (2 * ε / (1 + ε)) := by
  induction A generalizing N E with
  | ret a =>
    simp only [AdaptiveDGS.run, sub_self, abs_zero]
    have : 0 ≤ 2 * ε / (1 + ε) := div_nonneg (by linarith) (by linarith)
    exact mul_nonneg (Nat.cast_nonneg N) this
  | ask s hs k ih =>
    cases N with
    | zero => exact hN.elim
    | succ m =>
      have h1 := pmf_bind_tv
        (simAt D r s hr) (BDDDGSFiber.law D s (hr.trans_le hs))
        (fun v => (k v).run (fun s' _ => simAt D r s' hr))
        (fun v => (k v).run (fun s' hs' => BDDDGSFiber.law D s' (hr.trans_le hs')))
        (div_nonneg (by linarith) (by linarith))
        (mul_nonneg (Nat.cast_nonneg m) (div_nonneg (by linarith) (by linarith)))
        (fun S => remark3_single_tv D hr hs he he1 smooth S)
        (fun v S => ih v m (hN v) S)
        E
      refine h1.trans_eq ?_
      rw [Nat.cast_succ]; ring

/-- Printed `8 N ε` corollary for adaptive `BDDwDGS` oracle replacement. -/
theorem remark3_adaptive_8eps {α : Type} [MeasurableSpace α] [DiscreteMeasurableSpace α]
    (D : E n ≃L[ℝ] E n) {r ε : ℝ} (hr : 0 < r)
    (he : 0 ≤ ε) (he1 : ε < 1) (smooth : SmoothingAt (lattice D) r ε)
    (A : AdaptiveDGS n r α) (N : ℕ) (hN : A.Within N) (E : Set α) :
    |(A.run (fun s _ => simAt D r s hr)).toMeasure.real E -
     (A.run (fun s hs => BDDDGSFiber.law D s (hr.trans_le hs))).toMeasure.real E| ≤
      8 * (N : ℝ) * ε := by
  have h1 := remark3_adaptive_oracle D hr he he1 smooth A N hN E
  have h2 : 2 * ε / (1 + ε) ≤ 8 * ε := by
    have : 2 * ε / (1 + ε) ≤ 2 * ε := div_le_self (by linarith) (by linarith)
    linarith
  have h3 : (N : ℝ) * (2 * ε / (1 + ε)) ≤ (N : ℝ) * (8 * ε) :=
    mul_le_mul_of_nonneg_left h2 (Nat.cast_nonneg N)
  linarith

end
end Frodo.Security.Lattice.BDDRemark3

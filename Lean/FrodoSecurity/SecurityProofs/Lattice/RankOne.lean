import SecurityProofs.Lattice.SmoothingTV
import Mathlib.Analysis.SpecialFunctions.Gaussian.PoissonSummation

/-! Smoothing of a shifted Gaussian on a rank-one lattice. In coordinates
with lattice spacing one, a is the squared width. The normalized translated
mass has Fourier constant coefficient one. The sum of all nonzero dual
Gaussian weights bounds its error uniformly in the translation. -/
namespace Frodo.Security.Lattice.BDDRankOne
open MeasureTheory
open scoped BigOperators
noncomputable section

def mass (a x : ℝ) : ℝ :=
  (1 / a ^ (1/2 : ℝ)) * ∑' n : ℤ, Real.exp (-Real.pi/a * ((n : ℝ)-x)^2)

def dualWeight (a : ℝ) (n : ℤ) := Real.exp (-Real.pi*a * (n:ℝ)^2)

def dualTail (a : ℝ) : ℝ := ∑' n : ℤ, if n = 0 then 0 else dualWeight a n

def mode (a x : ℝ) (n : ℤ) : ℂ :=
  Complex.exp (-Real.pi*(a:ℂ)*(n:ℂ)^2 + 2*Real.pi*(Complex.I*x)*(n:ℂ))

private theorem norm_mode (a x : ℝ) (n : ℤ) : ‖mode a x n‖ = dualWeight a n := by
  rw [mode,Complex.norm_exp, dualWeight]
  congr 1
  simp [Complex.add_re,Complex.mul_re,Complex.mul_im,pow_two]

/-- The phase factors all have unit norm. The identity itself is the
shifted Gaussian Poisson summation theorem on ℤ. -/
theorem poisson {a : ℝ} (ha : 0 < a) (x : ℝ) :
    (mass a x : ℂ) = ∑' n : ℤ, mode a x n := by
  have h := (Complex.tsum_exp_neg_quadratic (a := (a:ℂ)) (by simpa using ha) (Complex.I*x)).symm
  unfold mass mode
  push_cast
  convert h using 2
  · rw [Complex.ofReal_cpow ha.le]
    push_cast
    rfl
  · simp_rw [←mul_assoc Complex.I,Complex.I_mul_I,neg_one_mul,←sub_eq_add_neg]

theorem dual_summable {a : ℝ} (ha : 0 < a) : Summable (dualWeight a) := by
  have decay := (isLittleO_exp_neg_mul_sq_cocompact (a := ((Real.pi*a:ℝ):ℂ))
    (by simpa using mul_pos Real.pi_pos ha) (-2)).isBigO.comp_tendsto Int.tendsto_coe_cofinite
  have sc := summable_of_isBigO (Real.summable_abs_int_rpow one_lt_two) decay
  have sn := summable_norm_iff.mpr sc
  apply sn.congr
  intro n
  simp [Function.comp_def,Complex.norm_exp,dualWeight,←Complex.ofReal_pow,
    ←Complex.ofReal_mul,←Complex.ofReal_neg,neg_mul]

/-- The dual-Gaussian tail gives the printed smoothing criterion in
dimension one. No equidistribution or distance hypothesis is required. -/
theorem smoothing {a : ℝ} (ha : 0 < a) (x : ℝ) : |mass a x - 1| ≤ dualTail a := by
  classical
  have sn : Summable (fun n => ‖mode a x n‖) := (dual_summable ha).congr (fun n => (norm_mode a x n).symm)
  have cut : Summable (fun n : ℤ => ‖if n = 0 then 0 else mode a x n‖) := by
    apply (sn.indicator {n | n ≠ 0}).congr
    intro n
    by_cases h : n = 0 <;> simp [h]
  have zero : mode a x 0 = 1 := by simp [mode]
  have sub : (mass a x : ℂ) - 1 = ∑' n : ℤ, if n = 0 then 0 else mode a x n := by
    rw [poisson ha,sn.of_norm.tsum_eq_add_tsum_ite 0,zero,add_sub_cancel_left]
  calc
    _ = ‖(mass a x : ℂ) - 1‖ := by rw [←Complex.ofReal_one,←Complex.ofReal_sub,Complex.norm_real,Real.norm_eq_abs]
    _ ≤ _ := by
      rw [sub]
      simpa [dualTail,apply_ite,norm_mode] using norm_tsum_le_tsum_norm cut

theorem measurable_mass (a : ℝ) : Measurable (mass a) := by
  unfold mass
  apply Measurable.const_mul
  let f := fun (n : ℤ) (x : ℝ) => Real.exp (-Real.pi/a * ((n:ℝ)-x)^2)
  let term := fun (n : ℤ) (x : ℝ) => ENNReal.ofReal (f n x)
  have hm : Measurable (fun x => (⨆ s : Finset ℤ, ∑ n ∈ s, term n x).toReal) :=
    (Measurable.iSup fun s => Finset.measurable_sum s fun n _ => by dsimp [term, f]; fun_prop).ennreal_toReal
  have heq : (fun x => (⨆ s : Finset ℤ, ∑ n ∈ s, term n x).toReal) = fun x => ∑' n : ℤ, f n x := by
    funext x
    rw [← ENNReal.tsum_eq_iSup_sum]
    by_cases hs : Summable (fun n : ℤ => f n x)
    · rw [← ENNReal.ofReal_tsum_of_nonneg (fun n => (Real.exp_pos _).le) hs,
        ENNReal.toReal_ofReal (tsum_nonneg fun n => (Real.exp_pos _).le)]
    · rw [tsum_eq_zero_of_not_summable hs]
      have htop : (∑' n : ℤ, term n x) = ⊤ := by
        by_contra hne
        exact hs ((ENNReal.summable_toReal hne).congr fun n =>
          ENNReal.toReal_ofReal (Real.exp_pos _).le)
      rw [htop, ENNReal.toReal_top]
  exact heq ▸ hm

/-- For any distribution of candidate translates, weighting by their
actual lattice Gaussian masses changes an arbitrary m-row decision event
by at most 2mε/(1+ε), provided the nonzero dual Gaussian mass is at most ε. -/
theorem product_event {X : Type*} [MeasurableSpace X] (μ : Measure X) [IsProbabilityMeasure μ]
    {a ε : ℝ} (ha : 0 < a) (he : 0 ≤ ε) (he1 : ε < 1) (tail : dualTail a ≤ ε)
    (shift : X → ℝ) (hs : Measurable shift) (m : ℕ) (E : Set (Fin m → X)) (hE : MeasurableSet E) :
    |(BDDSmoothingTV.tiltedRows μ (fun x => mass a (shift x)) m).real E -
      (Measure.pi fun _ : Fin m => μ).real E| ≤ m * (2*ε/(1+ε)) := by
  have band (x : X) : 1-ε ≤ mass a (shift x) ∧ mass a (shift x) ≤ 1+ε := by
    have h := abs_le.mp ((smoothing ha (shift x)).trans tail)
    constructor <;> linarith [h.1,h.2]
  have wi : Integrable (fun x => mass a (shift x)) μ := by
    apply (integrable_const (1+ε)).mono' (((measurable_mass a).comp hs).aestronglyMeasurable)
    exact Filter.Eventually.of_forall fun x => by
      dsimp only [Function.comp_apply]
      rw [Real.norm_eq_abs,abs_of_nonneg ((sub_pos.mpr he1).le.trans (band x).1)]
      exact (band x).2
  apply BDDSmoothingTV.product_event μ _ wi (K:=1) zero_lt_one he he1 _ m E hE
  simpa using band

end
end Frodo.Security.Lattice.BDDRankOne

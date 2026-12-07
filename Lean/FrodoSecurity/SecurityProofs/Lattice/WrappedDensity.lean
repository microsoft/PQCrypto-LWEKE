import SecurityProofs.Lattice.GaussianFourier
import Mathlib.MeasureTheory.Measure.HasOuterApproxClosed

/-! Recover the wrapped Gaussian measure from its characters. Absolute
summability constructs a continuous spectral series and the smoothing
tail bound makes its real part nonnegative. -/
namespace Frodo.Security.Lattice.BDDWrappedDensity
open MeasureTheory UnitAddTorus BDDGaussianFourier
open scoped BigOperators Real NNReal ENNReal ComplexConjugate
noncomputable section
set_option maxHeartbeats 800000
variable {d : Type} [Fintype d]

def weight (T : Matrix d d ℝ) (v : ℝ≥0) (k : d → ℤ) : ℝ :=
  Real.exp (-(2*π^2*(v:ℝ))*(∑ j, (dual T k j)^2))

private theorem coeff_zero (T : Matrix d d ℝ) (v : ℝ≥0) : weight T v 0 = 1 := by simp [weight,dual]

def tail (T : Matrix d d ℝ) (v : ℝ≥0) : ℝ := by
  classical
  exact ∑' k : d → ℤ, if k=0 then 0 else weight T v k

def series (T : Matrix d d ℝ) (v : ℝ≥0) : C(UnitAddTorus d,ℂ) :=
  ∑' k : d → ℤ, (weight T v k : ℂ) • mFourier k

def density (T : Matrix d d ℝ) (v : ℝ≥0) : C(UnitAddTorus d,ℝ) :=
  ⟨fun x => (series T v x).re, Complex.continuous_re.comp (series T v).continuous⟩

private theorem has_series (T : Matrix d d ℝ) (v : ℝ≥0) (hs : Summable (weight T v)) :
    HasSum (fun k : d → ℤ => (weight T v k:ℂ) • mFourier k) (series T v) := by
  apply Summable.hasSum
  apply Summable.of_norm
  apply hs.congr; intro k
  calc
    _ = ‖(weight T v k : ℂ)‖ * ‖mFourier k‖ := by rw [mFourier_norm, mul_one, Complex.norm_real,Real.norm_eq_abs,abs_of_pos (show 0 < weight T v k from Real.exp_pos _)]
    _ = _ := (norm_smul (weight T v k : ℂ) (mFourier k)).symm

/-- The actual continuous density is uniformly within the total
nonzero-frequency weight of one. -/
theorem band (T : Matrix d d ℝ) (v : ℝ≥0) (hs : Summable (weight T v)) (x : UnitAddTorus d) :
    |density T v x - 1| ≤ tail T v := by
  classical
  let term := fun k : d → ℤ => (weight T v k:ℂ) • mFourier k x
  have h : HasSum term (series T v x) := by
    simpa only [map_smul,ContinuousMap.evalCLM_apply,term] using (ContinuousMap.evalCLM ℂ x).hasSum (has_series T v hs)
  have zero : term 0 = 1 := by simp [term,coeff_zero,mFourier_zero]
  have small : Summable (fun k : d → ℤ => if k=0 then 0 else weight T v k) := by
    apply (hs.indicator {k | k ≠ 0}).congr; intro k; by_cases h : k=0 <;> simp [h]
  have norm (k : d → ℤ) : ‖term k‖ = weight T v k := by
    rw [show ‖term k‖ = ‖(weight T v k : ℂ)‖ * ‖mFourier k x‖ from norm_smul _ _,
      Complex.norm_real,Real.norm_eq_abs,abs_of_pos (show 0 < weight T v k from Real.exp_pos _)]
    simp only [mFourier,ContinuousMap.coe_mk,fourier_apply,norm_prod,Circle.norm_coe,Finset.prod_const_one,mul_one]
  have eq : series T v x - 1 = ∑' k : d → ℤ, if k=0 then 0 else term k := by
    rw [←h.tsum_eq,h.summable.tsum_eq_add_tsum_ite 0,zero,add_sub_cancel_left]
  apply (Complex.abs_re_le_norm (series T v x - 1)).trans
  rw [eq]
  have nn (k : d → ℤ) : ‖if k=0 then 0 else term k‖ = if k=0 then 0 else weight T v k := by
    by_cases z : k=0 <;> simp [z,norm]
  simpa only [nn,tail] using norm_tsum_le_tsum_norm (small.congr fun k => (nn k).symm)

private def integrate (μ : Measure (UnitAddTorus d)) [IsFiniteMeasure μ] : C(UnitAddTorus d,ℂ) →L[ℂ] ℂ := by
  let L : C(UnitAddTorus d,ℂ) →ₗ[ℂ] ℂ :=
    { toFun := fun f => ∫ y, f y ∂μ
      map_add' := fun f g => integral_add (f.continuous.integrable_of_hasCompactSupport (HasCompactSupport.of_compactSpace _))
        (g.continuous.integrable_of_hasCompactSupport (HasCompactSupport.of_compactSpace _))
      map_smul' := fun c f => by simp [integral_const_mul] }
  apply L.mkContinuous (μ.real Set.univ)
  intro f
  change ‖∫ y, f y ∂μ‖ ≤ μ.real Set.univ * ‖f‖
  simpa only [mul_comm] using norm_integral_le_of_norm_le_const (μ:=μ) (Filter.Eventually.of_forall (fun y => f.norm_coe_le_norm y))


private instance haarProb : IsProbabilityMeasure (haar d) :=
  inferInstanceAs (IsProbabilityMeasure (Measure.pi fun _ : d => AddCircle.haarAddCircle))

private theorem orth (j k : d → ℤ) :
    (∫ x, mFourier j x * mFourier (-k) x ∂haar d) = if k=j then 1 else 0 := by
  classical
  -- Mathlib's torus orthonormality uses the normalized product Haar measure.
  simpa only [mFourierLp,ContinuousMap.inner_toLp,← mFourier_neg,mul_comm] using!
    (orthonormal_iff_ite.mp orthonormal_mFourier) k j

private theorem spectral_integral (T : Matrix d d ℝ) (v : ℝ≥0) (hs : Summable (weight T v)) (k : d → ℤ) :
    (∫ y, (series T v * mFourier (-k)) y ∂haar d) = (weight T v k:ℂ) := by
  classical
  let L := (integrate (haar d)).comp (ContinuousLinearMap.mul ℂ C(UnitAddTorus d,ℂ) (mFourier (-k)))
  have h := L.hasSum (has_series T v hs)
  have term (j : d → ℤ) : L ((weight T v j : ℂ) • mFourier j) =
      if j=k then (weight T v k:ℂ) else 0 := by
    rw [map_smul]
    change (weight T v j : ℂ) * (∫ y, mFourier (-k) y * mFourier j y ∂haar d) = _
    rw [show (∫ y, mFourier (-k) y * mFourier j y ∂haar d) = _ from by
      simpa only [mul_comm] using orth j k]
    by_cases e : j=k <;> simp [e,Ne.symm]
  calc
    _ = L (series T v) := by change _ = ∫ y, (mFourier (-k) * series T v) y ∂haar d; rw [mul_comm]
    _ = _ := by rw [← h.tsum_eq]; simp [term]

private instance wrappedFinite (T : Matrix d d ℝ) (v : ℝ≥0) : IsFiniteMeasure (wrapped T v) :=
  Measure.isFiniteMeasure_map _ _

/-- Stone–Weierstrass identifies the integral of every continuous observable
against the wrapped Gaussian with its integral against the spectral series. -/
theorem observable (T : Matrix d d ℝ) (v : ℝ≥0) (hs : Summable (weight T v)) (f : C(UnitAddTorus d,ℂ)) :
    (∫ y, f y ∂wrapped T v) = (∫ y, (series T v * f) y ∂haar d) := by
  let L := (integrate (haar d)).comp (ContinuousLinearMap.mul ℂ C(UnitAddTorus d,ℂ) (series T v))
  have hd : Dense (Submodule.span ℂ (Set.range (mFourier (d:=d))) : Set C(UnitAddTorus d,ℂ)) := by
    rw [dense_iff_closure_eq,←Submodule.topologicalClosure_coe,span_mFourier_closure_eq_top]; rfl
  have eq : integrate (wrapped T v) = L := by
    apply ContinuousLinearMap.ext_on hd
    rintro _ ⟨k,rfl⟩
    have a := character T v (-k)
    have b := spectral_integral T v hs (-k)
    simp only [neg_neg] at a b
    exact a.trans b.symm
  exact DFunLike.congr_fun eq f

/-- The spectral density represents the actual probability measure. Its
only analytic premises are absolute summability and a dual tail at most
one. No primal density or transform identity is assumed. -/
theorem measure_eq (T : Matrix d d ℝ) (v : ℝ≥0) (hs : Summable (weight T v)) (small : tail T v ≤ 1) :
    wrapped T v = (haar d).withDensity (fun y => ENNReal.ofReal (density T v y)) := by
  let F := density T v
  have nonneg (y : UnitAddTorus d) : 0 ≤ F y := by
    have r := (abs_le.mp (band T v hs y)).1
    change 0 ≤ density T v y
    linarith
  have fi := F.continuous.integrable_of_hasCompactSupport (μ:=haar d) (HasCompactSupport.of_compactSpace _)
  haveI : IsFiniteMeasure ((haar d).withDensity fun y => ENNReal.ofReal (F y)) :=
    isFiniteMeasure_withDensity (by
      rw [← ofReal_integral_eq_lintegral_ofReal fi (Filter.Eventually.of_forall nonneg)]
      exact ENNReal.ofReal_ne_top)
  apply ext_of_forall_integral_eq_of_IsFiniteMeasure
  intro g
  let f : C(UnitAddTorus d,ℂ) := ⟨fun y => (g y:ℂ),Complex.continuous_ofReal.comp g.continuous⟩
  have e := congrArg Complex.re (observable T v hs f)
  have i := (series T v * f).continuous.integrable_of_hasCompactSupport (μ:=haar d) (HasCompactSupport.of_compactSpace _)
  change (∫ y, (g y:ℂ) ∂wrapped T v).re = (∫ y, (series T v * f) y ∂haar d).re at e
  rw [integral_complex_ofReal,Complex.ofReal_re] at e
  have ir : (∫ y, ((series T v * f) y).re ∂haar d) = (∫ y, (series T v * f) y ∂haar d).re := integral_re i
  rw [←ir] at e
  rw [integral_withDensity_eq_integral_toReal_smul (μ:=haar d) (f:=fun y => ENNReal.ofReal (F y))
    (ENNReal.measurable_ofReal.comp F.continuous.measurable) (Filter.Eventually.of_forall (fun _ => ENNReal.ofReal_lt_top)) (fun y => g y)]
  rw [e]; congr 1; funext y
  rw [ENNReal.toReal_ofReal (nonneg y)]
  simp [F,f,density,Complex.mul_re]

end
end Frodo.Security.Lattice.BDDWrappedDensity

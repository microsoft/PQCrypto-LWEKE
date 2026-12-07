import SecurityProofs.Lattice.Torus
import Mathlib.Probability.Distributions.Gaussian.Real

/-! Fourier coefficients of an actual multivariate Gaussian reduced modulo
the integer coordinate lattice after an arbitrary linear change of basis.
The expression involves the full transposed matrix, including off-diagonal
entries. -/
namespace Frodo.Security.Lattice.BDDGaussianFourier
open MeasureTheory ProbabilityTheory UnitAddTorus
open scoped BigOperators Real NNReal ENNReal
noncomputable section
variable {d : Type} [Fintype d]

/-- Coordinates of the dual frequency under the transpose of T. To wrap
modulo a primal basis matrix B, take T to be its inverse. -/
def dual (T : Matrix d d ℝ) (k : d → ℤ) (j : d) : ℝ := ∑ i, (k i:ℝ)*T i j

def wrap (T : Matrix d d ℝ) (x : d → ℝ) : UnitAddTorus d :=
  fun i => ((∑ j, T i j*x j : ℝ) : UnitAddCircle)

def wrapped (T : Matrix d d ℝ) (v : ℝ≥0) : Measure (UnitAddTorus d) :=
  (Measure.pi fun _ : d => gaussianReal 0 v).map (wrap T)

private theorem transpose_pair (T : Matrix d d ℝ) (k : d → ℤ) (x : d → ℝ) :
    (∑ i, (k i:ℝ)*(∑ j, T i j*x j)) = ∑ j, dual T k j*x j :=
  Matrix.dotProduct_mulVec (fun i => (k i : ℝ)) T x

private theorem factor (T : Matrix d d ℝ) (k : d → ℤ) (x : d → ℝ) :
    mFourier (-k) (wrap T x) = ∏ j, Complex.exp (((-2*π*dual T k j : ℝ):ℂ)*(x j:ℂ)*Complex.I) := by
  simp only [mFourier,ContinuousMap.coe_mk,wrap,fourier_coe_apply,Complex.ofReal_one,div_one,Pi.neg_apply,
    Int.cast_neg,←Complex.exp_sum]
  apply congrArg Complex.exp
  calc
    _ = (((-2*π*(∑ i, (k i:ℝ)*(∑ j, T i j*x j)) : ℝ):ℂ)*Complex.I) := by
      push_cast
      simp only [Finset.mul_sum, Finset.sum_mul]
      apply Finset.sum_congr rfl; intro i _
      apply Finset.sum_congr rfl; intro j _
      ring
    _ = _ := by
      rw [transpose_pair]
      push_cast
      simp only [Finset.mul_sum,Finset.sum_mul]
      apply Finset.sum_congr rfl; intro j _
      ring

private theorem wrap_cont (T : Matrix d d ℝ) : Continuous (wrap T) := by
  unfold wrap
  fun_prop

/-- Character integral of the actual pushforward probability measure,
without a density, invertibility or Fourier-transform hypothesis. -/
theorem character (T : Matrix d d ℝ) (v : ℝ≥0) (k : d → ℤ) :
    (∫ y, mFourier (-k) y ∂wrapped T v) =
      (Real.exp (-(2*π^2*(v:ℝ))*(∑ j, (dual T k j)^2)):ℂ) := by
  rw [wrapped,integral_map (wrap_cont T).measurable.aemeasurable (mFourier (-k)).continuous.aestronglyMeasurable]
  simp_rw [factor]
  let t := fun j => -2*π*dual T k j
  let f := fun j (x : ℝ) => Complex.exp ((t j:ℂ)*x*Complex.I)
  have one (j : d) : (∫ x : ℝ, f j x ∂gaussianReal 0 v) =
      Complex.exp (-(v:ℂ)*(t j:ℂ)^2/2) := by
    have e := charFun_gaussianReal (μ:=0) (v:=v) (t j)
    rw [charFun_apply_real] at e
    simpa only [Complex.ofReal_zero,mul_zero,zero_mul,zero_sub,neg_div,neg_mul] using e
  rw [show (∫ x : d → ℝ, ∏ j, f j (x j) ∂Measure.pi (fun _ : d => gaussianReal 0 v)) =
      ∏ j, ∫ x, f j x ∂gaussianReal 0 v from
    MeasureTheory.integral_fintype_prod_eq_prod (μ := fun _ : d => gaussianReal 0 v) (f := f)]
  simp_rw [one]
  rw [←Complex.exp_sum,Complex.ofReal_exp]
  apply congrArg Complex.exp
  simp only [t,Complex.ofReal_mul,Complex.ofReal_neg,Complex.ofReal_ofNat,Complex.ofReal_pow,Complex.ofReal_sum,
    Finset.mul_sum]
  apply Finset.sum_congr rfl; intro i _
  ring

def haar (d : Type) [Fintype d] : Measure (UnitAddTorus d) := Measure.pi (fun _ => AddCircle.haarAddCircle)

theorem coefficient (T : Matrix d d ℝ) (v : ℝ≥0) (F : C(UnitAddTorus d,ℝ))
    (nonneg : ∀ y, 0 ≤ F y)
    (density : (haar d).withDensity (fun y => ENNReal.ofReal (F y)) = wrapped T v) (k : d → ℤ) :
    mFourierCoeff (fun y => (F y:ℂ)) k =
      (Real.exp (-(2*π^2*(v:ℝ))*(∑ j, (dual T k j)^2)):ℂ) := by
  rw [← character,←density,integral_withDensity_eq_integral_toReal_smul (μ:=haar d) (f:=fun y => ENNReal.ofReal (F y))
    (ENNReal.measurable_ofReal.comp F.continuous.measurable) (Filter.Eventually.of_forall (fun _ => ENNReal.ofReal_lt_top)) (fun y => mFourier (-k) y)]
  change (∫ y, mFourier (-k) y • (F y:ℂ) ∂haar d) = _
  congr 1; funext y
  rw [ENNReal.toReal_ofReal (nonneg y),Complex.real_smul,smul_eq_mul,mul_comm]

end
end Frodo.Security.Lattice.BDDGaussianFourier

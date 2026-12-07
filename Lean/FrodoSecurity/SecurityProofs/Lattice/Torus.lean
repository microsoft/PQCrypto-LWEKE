import SecurityProofs.Lattice.SmoothingTV
import Mathlib.Analysis.Fourier.AddCircleMulti

/-! The Fourier step of smoothing in arbitrary finite dimension.
The coefficients here are integrals of the actual continuous function on
the torus. Only the nonzero frequencies contribute to translation error. -/
namespace Frodo.Security.Lattice.BDDTorus
open MeasureTheory UnitAddTorus
open scoped BigOperators
noncomputable section
variable {d : Type} [Fintype d]

def tail (F : C(UnitAddTorus d,ℂ)) : ℝ := by
  classical
  exact ∑' k : d → ℤ, if k=0 then 0 else ‖mFourierCoeff F k‖

/-- Fourier inversion gives a uniform bound by the entire nonzero-frequency
mass for every shift of the n-dimensional torus. -/
theorem smoothing (F : C(UnitAddTorus d,ℂ)) (hs : Summable (mFourierCoeff F)) (x : UnitAddTorus d) :
    ‖F x - mFourierCoeff F 0‖ ≤ tail F := by
  classical
  let term := fun k : d → ℤ => mFourierCoeff F k • mFourier k x
  have hn (k : d → ℤ) : ‖term k‖ = ‖mFourierCoeff F k‖ := by
    simp [term,norm_smul,mFourier,fourier_apply,norm_prod,Circle.norm_coe]
  have zero : term 0 = mFourierCoeff F 0 := by simp [term,mFourier_zero]
  have sum : HasSum term (F x) := hasSum_mFourier_series_apply_of_summable hs x
  have eq : F x - mFourierCoeff F 0 = ∑' k : d → ℤ, if k=0 then 0 else term k := by
    rw [←sum.tsum_eq,sum.summable.tsum_eq_add_tsum_ite 0,zero,add_sub_cancel_left]
  have normSummable : Summable (fun k : d → ℤ => ‖if k=0 then 0 else term k‖) := by
    apply (hs.norm.indicator {k | k ≠ 0}).congr
    intro k
    by_cases h : k=0 <;> simp [h,hn]
  rw [eq]
  simpa [tail,apply_ite,hn] using norm_tsum_le_tsum_norm normSummable

/-- After bounding the absolute nonzero Fourier coefficients by the dual
Gaussian weights, their sum controls any decision on m independent rows.
The input shift can depend jointly on the residue and the real output. -/
theorem product_event {X : Type*} [MeasurableSpace X] (μ : Measure X) [IsProbabilityMeasure μ]
    (F : C(UnitAddTorus d,ℂ)) (hs : Summable (mFourierCoeff F))
    {K ε : ℝ} (hK : 0 < K) (he : 0 ≤ ε) (he1 : ε < 1) (mean : (mFourierCoeff F 0).re = K)
    (small : tail F ≤ K*ε) (shift : X → UnitAddTorus d) (hm : Measurable shift)
    (m : ℕ) (A : Set (Fin m → X)) (hA : MeasurableSet A) :
    |(BDDSmoothingTV.tiltedRows μ (fun x => (F (shift x)).re) m).real A -
      (Measure.pi fun _ : Fin m => μ).real A| ≤ m*(2*ε/(1+ε)) := by
  have band (x : X) : K*(1-ε) ≤ (F (shift x)).re ∧ (F (shift x)).re ≤ K*(1+ε) := by
    have h := (Complex.abs_re_le_norm (F (shift x) - mFourierCoeff F 0)).trans ((smoothing F hs _).trans small)
    rw [Complex.sub_re,mean,abs_le] at h
    constructor <;> nlinarith only [h.1,h.2]
  have wi : Integrable (fun x => (F (shift x)).re) μ := by
    apply (integrable_const (K*(1+ε))).mono' ((Complex.continuous_re.measurable.comp F.continuous.measurable).comp hm).aestronglyMeasurable
    exact Filter.Eventually.of_forall fun x => by
      change |(F (shift x)).re| ≤ _
      rw [abs_of_nonneg ((mul_pos hK (sub_pos.mpr he1)).le.trans (band x).1)]
      exact (band x).2
  exact BDDSmoothingTV.product_event μ _ wi hK he he1 band m A hA

end
end Frodo.Security.Lattice.BDDTorus

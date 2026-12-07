import SecurityProofs.Lattice.PrimalAgreement
import SecurityProofs.Lattice.PrimalContinuity

/-! Full-rank Gaussian Poisson smoothing in primal coordinates. Both the
translated primal lattice sum and the nonzero dual Fourier sum are explicit.
The basis volume and the Euclidean Gaussian normalization appear separately. -/
namespace Frodo.Security.Lattice.BDDPrimalSmoothing
open MeasureTheory Set BDDPrimalFold BDDPrimalAgreement
open scoped ENNReal NNReal
noncomputable section

/-- Exact Poisson identity for the same full basis and Gaussian. The
right side is the real part of the convergent dual-character series. -/
theorem poisson (n : ℕ) (T : V (Fin n) ≃L[ℝ] V (Fin n)) (v : ℝ≥0) (hv : v ≠ 0)
    (hs : Summable (BDDWrappedDensity.weight (matrix T) v)) (small : BDDWrappedDensity.tail (matrix T) v ≤ 1)
    (x : V (Fin n)) :
    normalizer n T v * mass n T v x = ENNReal.ofReal (BDDWrappedDensity.density (matrix T) v (project x)) := by
  rw [←sum_eq]
  exact every_of_continuous n T v hv hs small (BDDPrimalContinuity.continuous_lift n T v hv) x

/-- For every center, including points on the faces of a fundamental cell,
the true primal lattice mass times its covolume and Gaussian normalizer
differs from one by at most the nonzero dual Gaussian mass. -/
theorem smoothing (n : ℕ) (T : V (Fin n) ≃L[ℝ] V (Fin n)) (v : ℝ≥0) (hv : v ≠ 0)
    (hs : Summable (BDDWrappedDensity.weight (matrix T) v)) (small : BDDWrappedDensity.tail (matrix T) v ≤ 1)
    (x : V (Fin n)) :
    |(normalizer n T v * mass n T v x).toReal - 1| ≤ BDDWrappedDensity.tail (matrix T) v :=
  band_of_continuous n T v hv hs small (BDDPrimalContinuity.continuous_lift n T v hv) x

/-- Batch distance for an arbitrary measurable shift of the actual primal
sum. The reference row law may itself be continuous. -/
theorem product_event {X : Type} [MeasurableSpace X] (μ : Measure X) [IsProbabilityMeasure μ]
    (n : ℕ) (T : V (Fin n) ≃L[ℝ] V (Fin n)) (v : ℝ≥0) (hv : v ≠ 0)
    (hs : Summable (BDDWrappedDensity.weight (matrix T) v)) {ε : ℝ} (he : 0 ≤ ε) (he1 : ε < 1)
    (small : BDDWrappedDensity.tail (matrix T) v ≤ ε) (shift : X → V (Fin n)) (hm : Measurable shift)
    (m : ℕ) (E : Set (Fin m → X)) (hE : MeasurableSet E) :
    let w := fun x => (normalizer n T v * mass n T v (shift x)).toReal
    |(BDDSmoothingTV.tiltedRows μ w m).real E - (Measure.pi fun _ : Fin m => μ).real E| ≤ m * (2*ε/(1+ε)) := by
  let w := fun x => (sumAt n T v (shift x)).toReal
  have bounded (x : X) : 1-ε ≤ w x ∧ w x ≤ 1+ε := by
    have bd := abs_le.mp ((smoothing n T v hv hs (small.trans he1.le) (shift x)).trans small)
    rw [←sum_eq] at bd
    change 1-ε ≤ (sumAt n T v (shift x)).toReal ∧ (sumAt n T v (shift x)).toReal ≤ 1+ε
    constructor <;> linarith [bd.1,bd.2]
  have wi : Integrable w μ := by
    have mw : Measurable w := ENNReal.measurable_toReal.comp ((BDDPrimalContinuity.continuous_lift n T v hv).measurable.comp hm)
    exact (integrable_const (1+ε)).mono' mw.aestronglyMeasurable (Filter.Eventually.of_forall (fun x => by
      rw [Real.norm_eq_abs,abs_of_nonneg (show 0 ≤ w x from ENNReal.toReal_nonneg)]; exact (bounded x).2))
  have bd := BDDSmoothingTV.product_event μ w wi (K:=1) zero_lt_one he he1 (by simpa using bounded) m E hE
  simpa only [w,sum_eq] using bd

end
end Frodo.Security.Lattice.BDDPrimalSmoothing

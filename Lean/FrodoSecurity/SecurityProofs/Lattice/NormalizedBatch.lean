import SecurityProofs.Lattice.Product

/-! Eliminate the normalizing constant in a probability density and compare
independent batches of rows on arbitrary measurable acceptance events. -/
namespace Frodo.Security.Lattice.BDDNormalizedBatch
open MeasureTheory Set
open scoped BigOperators ENNReal
noncomputable section
variable {X : Type*} [MeasurableSpace X]

/-- The unknown multiplier of an integrable likelihood is fixed by the
total mass of the observed row law. -/
theorem normalize (P Q : Measure X) [IsProbabilityMeasure P] (f : X → ℝ)
    (fi : Integrable f Q) {c : ℝ} (hc : 0 < c) (fp : ∀ x, 0 ≤ f x)
    (law : P = BDDProduct.weighted Q (fun x => c*f x)) :
    c * (∫ x, f x ∂Q) = 1 := by
  have value := BDDProduct.weighted_apply Q _ (fi.const_mul c) (fun x => mul_nonneg hc.le (fp x)) univ MeasurableSet.univ
  rw [←law,measure_univ,Measure.restrict_univ,integral_const_mul] at value
  simpa only [ENNReal.toReal_one,ENNReal.toReal_ofReal (mul_nonneg hc.le (integral_nonneg fp))]
    using congrArg ENNReal.toReal value.symm

/-- A likelihood within relative ε of one common positive level yields a
bound on the whole batch of actual normalized rows, with no remaining
normalization or statistical-distance hypothesis. -/
theorem batch (P Q : Measure X) [IsProbabilityMeasure P] [IsProbabilityMeasure Q]
    (f : X → ℝ) (fi : Integrable f Q) {c K ε : ℝ} (hc : 0 < c) (hK : 0 < K)
    (he : 0 ≤ ε) (he1 : ε < 1) (bands : ∀ x, K*(1-ε) ≤ f x ∧ f x ≤ K*(1+ε))
    (law : P = BDDProduct.weighted Q (fun x => c*f x)) (m : ℕ)
    (E : Set (Fin m → X)) (hm : MeasurableSet E) :
    |(Measure.pi (fun _ : Fin m => P)).real E - (Measure.pi (fun _ : Fin m => Q)).real E| ≤
      m*(2*ε/(1+ε)) := by
  have fp (x : X) : 0 ≤ f x := (mul_nonneg hK.le (sub_pos.mpr he1).le).trans (bands x).1
  have mass := normalize P Q f fi hc fp law
  have nz : (∫ x, f x ∂Q) ≠ 0 := by intro h; rw [h,mul_zero] at mass; exact zero_ne_one mass
  have actual : P = BDDProduct.weighted Q (fun x => f x / (∫ y, f y ∂Q)) := by
    rw [law]
    congr 1
    funext x
    apply (eq_div_iff nz).mpr
    calc
      _ = f x * (c*(∫ y, f y ∂Q)) := by ring
      _ = f x := by rw [mass,mul_one]
  rw [actual,BDDProduct.pi_weighted Q _ (fi.div_const _) (fun x => div_nonneg (fp x) (integral_nonneg fp))]
  exact BDDSmoothingTV.product_event Q f fi hK he he1 bands m E hm

end
end Frodo.Security.Lattice.BDDNormalizedBatch

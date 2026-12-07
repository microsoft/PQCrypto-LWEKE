import SecurityProofs.Lattice.Root
import SecurityProofs.Lattice.MetricCoset

/-! Full-rank residual Gaussian smoothing for the BDD construction. D is
any basis of the discrete-Gaussian sample lattice. Its integral-pairing
dual is the primal lattice used in the smoothing-width promise. -/
namespace Frodo.Security.Lattice.BDDResidualSmoothing
open MeasureTheory Set BDDBasisMetric BDDMetricCoset BDDPrimalFold BDDPrimalAgreement BDDCovariance
open scoped ENNReal NNReal Real
noncomputable section
set_option maxHeartbeats 1000000

/-- The reference normalization is the covolume in whitened coordinates.
The dimensionless Gaussian used there has variance 1/(2π). -/
def chart {R s q : ℝ} (hR : 0 < R) (hs : 0 < s) (hq : 0 < q) (D : E n ≃L[ℝ] E n) (v : E n) :=
  array (transform q hq D (BDDRoot.iso R s hR hs v))

/-- For every physical center t, the determinant-normalized translated
qDℤⁿ mass of exp(-π precision) lies in [1-ε,1+ε]. This uses precisely
the radius, minimum width and dual-lattice mass promises. -/
theorem smoothing {C α q r R η ε : ℝ} (hc : 1 < C) (ha : 0 < α) (hq : 0 < q)
    (hr : 0 < r) (hR : r ≤ R) (hη : 0 ≤ η) (width : C*q*η ≤ r) (he : ε ≤ 1)
    (D : E n ≃L[ℝ] E n) (smooth : SmoothingAt (lattice D) η ε)
    (x : E n) (near : ‖x‖ ≤ BDDOHCP.radius C α q r) (t : E n) :
    let v := q⁻¹ • x
    let T := chart (hr.trans_le hR) (div_pos ha (zero_lt_one.trans hc)) hq D v
    |(covol T * cosetMass q R (α/C) D v t).toReal-1| ≤ ε := by
  let v := q⁻¹ • x
  let P := BDDRoot.iso R (α/C) (hr.trans_le hR) (div_pos ha (zero_lt_one.trans hc)) v
  let F := array (transform q hq D P)
  have a := smooth_basis hc ha hq hr hR hη width D P smooth x near
    (BDDRoot.inv_adjoint_norm_sq R (α/C) _ _ v)
  have b := BDDPrimalSmoothing.smoothing n F var var_ne a.1 (a.2.trans he) (coordShift q D t)
  rw [norm_const,mass_eq hq D P v t (BDDRoot.iso_norm_sq _ _ _ _ v)] at b
  exact b.trans a.2

/-- Statistical distance for any measurable shift of the actual residual
coset weight, over m independent rows and any measurable acceptance set. -/
theorem product_event {X : Type} [MeasurableSpace X] (μ : Measure X) [IsProbabilityMeasure μ]
    {C α q r R η ε : ℝ} (hc : 1 < C) (ha : 0 < α) (hq : 0 < q)
    (hr : 0 < r) (hR : r ≤ R) (hη : 0 ≤ η) (width : C*q*η ≤ r) (he : 0 ≤ ε) (he1 : ε < 1)
    (D : E n ≃L[ℝ] E n) (smooth : SmoothingAt (lattice D) η ε)
    (x : E n) (near : ‖x‖ ≤ BDDOHCP.radius C α q r)
    (t : X → E n) (ht : Measurable t) (m : ℕ) (A : Set (Fin m → X)) (hA : MeasurableSet A) :
    let v := q⁻¹ • x
    let T := chart (hr.trans_le hR) (div_pos ha (zero_lt_one.trans hc)) hq D v
    let w := fun y => (covol T * cosetMass q R (α/C) D v (t y)).toReal
    |(BDDSmoothingTV.tiltedRows μ w m).real A - (Measure.pi (fun _ : Fin m => μ)).real A| ≤ m*(2*ε/(1+ε)) := by
  let v := q⁻¹ • x
  let P := BDDRoot.iso R (α/C) (hr.trans_le hR) (div_pos ha (zero_lt_one.trans hc)) v
  let F := array (transform q hq D P)
  have a := smooth_basis hc ha hq hr hR hη width D P smooth x near
    (BDDRoot.inv_adjoint_norm_sq R (α/C) _ _ v)
  have hcont : Measurable (fun y => coordShift q D (t y)) :=
    (coords n).continuous.measurable.comp (D.symm.continuous.measurable.comp (ht.const_smul (q : ℝ)⁻¹))
  have b := BDDPrimalSmoothing.product_event μ n F var var_ne a.1 he he1 a.2
    (fun y => coordShift q D (t y)) hcont m A hA
  let W := fun y => (normalizer n F var * mass n F var (coordShift q D (t y))).toReal
  change |(BDDSmoothingTV.tiltedRows μ W m).real A - _| ≤ _ at b
  have eq : W = fun y => (covol F * cosetMass q R (α/C) D v (t y)).toReal := by
    funext y; dsimp only [W]; rw [norm_const,mass_eq hq D P v (t y) (BDDRoot.iso_norm_sq _ _ _ _ v)]
  rw [eq] at b
  exact b

end
end Frodo.Security.Lattice.BDDResidualSmoothing

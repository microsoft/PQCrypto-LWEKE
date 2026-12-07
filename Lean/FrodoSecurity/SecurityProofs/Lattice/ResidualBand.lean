import SecurityProofs.Lattice.ResidualSmoothing

/-! Remove the covolume normalization from the pointwise BDD estimate.
The true coset mass is finite at every physical center and gives an
integrable weight for an arbitrary measurable shift of any row law. -/
namespace Frodo.Security.Lattice.BDDResidualBand
open MeasureTheory BDDPrimalFold BDDMetricCoset BDDBasisMetric BDDCovariance
open scoped InnerProductSpace NNReal ENNReal
noncomputable section

theorem measurable_mass (q R s : ℝ) (D : E n ≃L[ℝ] E n) (v : E n) :
    Measurable (cosetMass q R s D v) := by
  unfold cosetMass
  have heq : (fun t => ∑' z : ZGrid (Fin n), ENNReal.ofReal (Real.exp (-Real.pi * BDDKernel.precision R s v (q • D ((coords n).symm z) + t)))) =
      fun t => ⨆ S : Finset (ZGrid (Fin n)), ∑ z ∈ S,
        ENNReal.ofReal (Real.exp (-Real.pi * BDDKernel.precision R s v (q • D ((coords n).symm z) + t))) :=
    funext fun t => ENNReal.tsum_eq_iSup_sum
  rw [heq]
  apply Measurable.iSup; intro S
  refine Finset.measurable_sum S fun z _ => ?_
  apply ENNReal.measurable_ofReal.comp
  apply Real.continuous_exp.measurable.comp
  unfold BDDKernel.precision
  fun_prop

theorem covol_pos (T : Arr n ≃L[ℝ] Arr n) : 0 < (covol T).toReal := by
  have h := T.toLinearEquiv.isUnit_det'.ne_zero
  change 0 < (ENNReal.ofReal |(LinearMap.det T.toLinearMap)⁻¹|).toReal
  rw [ENNReal.toReal_ofReal (abs_nonneg _)]
  exact abs_pos.mpr (inv_ne_zero h)

/-- Convert a normalized uniform band into finite, integrable raw masses
with their common strictly positive reference level. -/
theorem of_band {X : Type} [MeasurableSpace X] (μ : Measure X) [IsProbabilityMeasure μ]
    (T : Arr n ≃L[ℝ] Arr n) (M : X → ℝ≥0∞) (hm : Measurable M) {ε : ℝ} (he1 : ε < 1)
    (h : ∀ y, |(covol T * M y).toReal-1| ≤ ε) :
    let K := (covol T).toReal⁻¹
    0 < K ∧ (∀ y, M y ≠ ⊤) ∧ Integrable (fun y => (M y).toReal) μ ∧
      ∀ y, K*(1-ε) ≤ (M y).toReal ∧ (M y).toReal ≤ K*(1+ε) := by
  let c := (covol T).toReal
  have cp : 0 < c := covol_pos T
  have raw (y : X) : c⁻¹*(1-ε) ≤ (M y).toReal ∧ (M y).toReal ≤ c⁻¹*(1+ε) := by
    have b := abs_le.mp (h y)
    rw [ENNReal.toReal_mul] at b
    change -ε ≤ c*(M y).toReal-1 ∧ c*(M y).toReal-1 ≤ ε at b
    constructor
    · rw [←div_eq_inv_mul,div_le_iff₀ cp]
      linarith [b.1,mul_comm c (M y).toReal]
    · rw [←div_eq_inv_mul,le_div_iff₀ cp]
      linarith [b.2,mul_comm c (M y).toReal]
  refine ⟨inv_pos.mpr cp,?_,?_,raw⟩
  · intro y top
    have b := (raw y).1
    rw [top,ENNReal.toReal_top] at b
    exact (not_le.mpr (mul_pos (inv_pos.mpr cp) (sub_pos.mpr he1))) b
  · apply (integrable_const (c⁻¹*(1+ε))).mono' (ENNReal.measurable_toReal.comp hm).aestronglyMeasurable
    exact Filter.Eventually.of_forall (fun y => by simpa only [Function.comp_apply,Real.norm_eq_abs,abs_of_nonneg ENNReal.toReal_nonneg] using (raw y).2)

theorem band {X : Type} [MeasurableSpace X] (μ : Measure X) [IsProbabilityMeasure μ]
    {C α q r R η ε : ℝ} (hc : 1 < C) (ha : 0 < α) (hq : 0 < q)
    (hr : 0 < r) (hR : r ≤ R) (hη : 0 ≤ η) (width : C*q*η ≤ r) (he1 : ε < 1)
    (D : E n ≃L[ℝ] E n) (smooth : SmoothingAt (lattice D) η ε)
    (x : E n) (near : ‖x‖ ≤ BDDOHCP.radius C α q r) (t : X → E n) (ht : Measurable t) :
    let M := fun y => cosetMass q R (α/C) D (q⁻¹ • x) (t y)
    ∃ K : ℝ, 0 < K ∧ (∀ y, M y ≠ ⊤) ∧ Integrable (fun y => (M y).toReal) μ ∧
      ∀ y, K*(1-ε) ≤ (M y).toReal ∧ (M y).toReal ≤ K*(1+ε) := by
  let v := q⁻¹ • x
  let T := BDDResidualSmoothing.chart (hr.trans_le hR) (div_pos ha (zero_lt_one.trans hc)) hq D v
  refine ⟨(covol T).toReal⁻¹,of_band μ T _ ((measurable_mass _ _ _ D v).comp ht) he1 ?_⟩
  exact fun y => BDDResidualSmoothing.smoothing hc ha hq hr hR hη width he1.le D smooth x near (t y)

end
end Frodo.Security.Lattice.BDDResidualBand

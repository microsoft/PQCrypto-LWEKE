import SecurityProofs.Lattice.PrimalFold

/-! Agreement of the primal translated sum with the spectral density. The
algebraic lift is valid at every real shift, including cell faces. -/
namespace Frodo.Security.Lattice.BDDPrimalAgreement
open MeasureTheory Set ProbabilityTheory BDDGaussianFourier BDDPrimalFold
open scoped ENNReal NNReal Real
noncomputable section
open private BDDPrimalFold.project_shift BDDPrimalFold.repr_proj BDDPrimalFold.repr_meas from SecurityProofs.Lattice.PrimalFold
variable {d : Type} [Fintype d] [DecidableEq d]

def sumAt (n : ℕ) (T : V (Fin n) ≃L[ℝ] V (Fin n)) (v : ℝ≥0) (x : V (Fin n)) : ℝ≥0∞ :=
  ∑' z : ZGrid (Fin n), covol T * gauss n v (T.symm ((z:V (Fin n))+x))

set_option maxHeartbeats 800000 in
theorem lift_primal (f : V d → ℝ≥0∞) (x : V d) :
    primal f (project x) = ∑' z : ZGrid d, f ((z:V d)+x) := by
  let b := Pi.basisFun ℝ d
  let u : ZGrid d := ZSpan.floor b x
  let r := ZSpan.fract b x
  have split : (u:V d)+r = x := by simp only [u,r,ZSpan.fract_apply]; abel
  have mem : r ∈ cube d := by
    simpa only [r,b,cube,ZSpan.fundamentalDomain_pi_basisFun] using ZSpan.fract_mem_fundamentalDomain b x
  have rep : repr (project x) = r := by
    rw [←split,BDDPrimalFold.project_shift]
    exact BDDPrimalFold.repr_proj r mem
  unfold primal
  rw [rep]
  calc
    _ = ∑' z : ZGrid d, f (((z+u : ZGrid d):V d)+r) := ((Equiv.addRight u).tsum_eq _).symm
    _ = _ := by simp only [Submodule.coe_add,add_assoc,split]

omit [Fintype d] [DecidableEq d] in
theorem projected : IsOpenQuotientMap (project (d:=d)) :=
  IsOpenQuotientMap.piMap (fun _ : d => (QuotientAddGroup.isOpenQuotientMap_mk : IsOpenQuotientMap (fun x : ℝ => (x:UnitAddCircle))))

theorem ae (n : ℕ) (T : V (Fin n) ≃L[ℝ] V (Fin n)) (v : ℝ≥0) (hv : v ≠ 0)
    (hs : Summable (BDDWrappedDensity.weight (matrix T) v)) (small : BDDWrappedDensity.tail (matrix T) v ≤ 1) :
    primal (fun x => covol T * gauss n v (T.symm x)) =ᵐ[haar (Fin n)]
      fun y => ENNReal.ofReal (BDDWrappedDensity.density (matrix T) v y) := by
  letI : SigmaFinite (haar (Fin n)) :=
    inferInstanceAs (SigmaFinite (Measure.pi fun _ : Fin n => AddCircle.haarAddCircle))
  have hm : Measurable (gauss n v) :=
    ENNReal.measurable_ofReal.comp (Finset.measurable_prod _ (fun i _ => (measurable_gaussianPDFReal 0 v).comp (measurable_pi_apply i)))
  have m : Measurable (primal (fun x => covol T * gauss n v (T.symm x))) := by
    have heq : primal (fun x => covol T * gauss n v (T.symm x)) =
        fun y => ⨆ s : Finset (ZGrid (Fin n)), ∑ z ∈ s, covol T * gauss n v (T.symm ((z : V (Fin n)) + repr y)) :=
      funext fun y => ENNReal.tsum_eq_iSup_sum
    rw [heq]
    exact Measurable.iSup fun s => Finset.measurable_sum s fun z _ =>
      measurable_const.mul (hm.comp (T.symm.continuous.measurable.comp (measurable_const.add BDDPrimalFold.repr_meas)))
  apply (withDensity_eq_iff_of_sigmaFinite m.aemeasurable
    (ENNReal.measurable_ofReal.comp (BDDWrappedDensity.density (matrix T) v).continuous.measurable).aemeasurable).mp
  exact (BDDPrimalFold.gaussian n T v hv).symm.trans (BDDWrappedDensity.measure_eq (matrix T) v hs small)

/-- Once the primal translate series is continuous, equality is pointwise
for every Euclidean shift. The fundamental-cell representative may jump
at an integer, whereas the translate series is unchanged there. -/
theorem every_of_continuous (n : ℕ) (T : V (Fin n) ≃L[ℝ] V (Fin n)) (v : ℝ≥0) (hv : v ≠ 0)
    (hs : Summable (BDDWrappedDensity.weight (matrix T) v)) (small : BDDWrappedDensity.tail (matrix T) v ≤ 1)
    (cont : Continuous (sumAt n T v)) (x : V (Fin n)) :
    sumAt n T v x = ENNReal.ofReal (BDDWrappedDensity.density (matrix T) v (project x)) := by
  let f := fun x => covol T * gauss n v (T.symm x)
  have lift : primal f ∘ project = sumAt n T v := funext (lift_primal f)
  have cp : Continuous (primal f) := projected.continuous_comp_iff.mp (lift ▸ cont)
  letI : Measure.IsOpenPosMeasure (haar (Fin n)) := inferInstanceAs (Measure.IsOpenPosMeasure (Measure.pi fun _ : Fin n => AddCircle.haarAddCircle))
  have eq := (haar (Fin n)).eq_of_ae_eq (ae n T v hv hs small) cp
    (ENNReal.continuous_ofReal.comp (BDDWrappedDensity.density (matrix T) v).continuous)
  exact (lift_primal f x).symm.trans (congrFun eq (project x))

/-- At least one fundamental-cell translate has finite primal mass at
every positive variance. This is enough to dominate narrower Gaussians. -/
theorem finite_center (n : ℕ) (T : V (Fin n) ≃L[ℝ] V (Fin n)) (v : ℝ≥0) (hv : v ≠ 0) :
    ∃ x, sumAt n T v x < ⊤ := by
  let f := fun x => covol T * gauss n v (T.symm x)
  have hm : Measurable (gauss n v) :=
    ENNReal.measurable_ofReal.comp (Finset.measurable_prod _ (fun i _ => (measurable_gaussianPDFReal 0 v).comp (measurable_pi_apply i)))
  have m : Measurable (primal f) := by
    have heq : primal f = fun y => ⨆ s : Finset (ZGrid (Fin n)), ∑ z ∈ s, f ((z : V (Fin n)) + repr y) :=
      funext fun y => ENNReal.tsum_eq_iSup_sum
    rw [heq]
    exact Measurable.iSup fun s => Finset.measurable_sum s fun z _ =>
      measurable_const.mul (hm.comp (T.symm.continuous.measurable.comp (measurable_const.add BDDPrimalFold.repr_meas)))
  haveI : IsFiniteMeasure (wrapped (matrix T) v) := Measure.isFiniteMeasure_map _ _
  haveI : IsProbabilityMeasure (haar (Fin n)) :=
    inferInstanceAs (IsProbabilityMeasure (Measure.pi fun _ : Fin n => AddCircle.haarAddCircle))
  have fin : (∫⁻ y, primal f y ∂haar (Fin n)) ≠ ⊤ := by
    have h := measure_ne_top (wrapped (matrix T) v) Set.univ
    rw [BDDPrimalFold.gaussian n T v hv,withDensity_apply _ MeasurableSet.univ,Measure.restrict_univ] at h
    exact h
  obtain ⟨y,hy⟩ := (ae_lt_top m fin).exists
  exact ⟨repr y, hy⟩

/-- Unnormalized lattice Gaussian with precision given by the full
quadratic form of the inverse coordinate transformation. -/
def mass (n : ℕ) (T : V (Fin n) ≃L[ℝ] V (Fin n)) (v : ℝ≥0) (x : V (Fin n)) : ℝ≥0∞ :=
  ∑' z : ZGrid (Fin n), ENNReal.ofReal (Real.exp
    (-(∑ i, (T.symm ((z:V (Fin n))+x) i)^2)/(2*(v:ℝ))))

def normalizer (n : ℕ) (T : V (Fin n) ≃L[ℝ] V (Fin n)) (v : ℝ≥0) : ℝ≥0∞ :=
  covol T * ENNReal.ofReal ((Real.sqrt (2*π*(v:ℝ)))⁻¹^n)

theorem sum_eq (n : ℕ) (T : V (Fin n) ≃L[ℝ] V (Fin n)) (v : ℝ≥0) (x : V (Fin n)) :
    sumAt n T v x = normalizer n T v * mass n T v x := by
  unfold sumAt normalizer mass
  rw [← ENNReal.tsum_mul_left]
  apply tsum_congr; intro z
  unfold gauss
  simp only [gaussianPDFReal,sub_zero,Finset.prod_mul_distrib,Finset.prod_const,Finset.card_univ,
    Fintype.card_fin,← Real.exp_sum,← Finset.sum_div,Finset.sum_neg_distrib,
    ENNReal.ofReal_mul (pow_nonneg (inv_nonneg.mpr (Real.sqrt_nonneg _)) n),mul_assoc]

theorem band_of_continuous (n : ℕ) (T : V (Fin n) ≃L[ℝ] V (Fin n)) (v : ℝ≥0) (hv : v ≠ 0)
    (hs : Summable (BDDWrappedDensity.weight (matrix T) v)) (small : BDDWrappedDensity.tail (matrix T) v ≤ 1)
    (cont : Continuous (sumAt n T v)) (x : V (Fin n)) :
    |(normalizer n T v * mass n T v x).toReal-1| ≤ BDDWrappedDensity.tail (matrix T) v := by
  have bound := BDDWrappedDensity.band (matrix T) v hs (project x)
  have nn : 0 ≤ BDDWrappedDensity.density (matrix T) v (project x) := by linarith [(abs_le.mp bound).1]
  rwa [←sum_eq,every_of_continuous n T v hv hs small cont,ENNReal.toReal_ofReal nn]

end
end Frodo.Security.Lattice.BDDPrimalAgreement

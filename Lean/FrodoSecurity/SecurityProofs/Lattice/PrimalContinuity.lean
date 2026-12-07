import SecurityProofs.Lattice.PrimalFold
import Mathlib.Analysis.Normed.Group.FunctionSeries

/-! Local uniform convergence of the primal Gaussian translate sum for
every invertible lattice basis. Fold the broader Gaussian once to obtain
a summable majorant, then compare translations on a neighborhood. -/
namespace Frodo.Security.Lattice.BDDPrimalContinuity
open MeasureTheory ProbabilityTheory Set BDDPrimalFold BDDGaussianFourier
open scoped ENNReal NNReal BigOperators Topology
noncomputable section
variable {n : ℕ}
private def term (T : V (Fin n) ≃L[ℝ] V (Fin n)) (v : ℝ≥0) (z : ZGrid (Fin n)) (x : V (Fin n)) : ℝ :=
  |(LinearMap.det T.toLinearMap)⁻¹| * ∏ i, gaussianPDFReal 0 v (T.symm ((z:V (Fin n))+x) i)

private theorem term_nn (T : V (Fin n) ≃L[ℝ] V (Fin n)) (v : ℝ≥0) (z : ZGrid (Fin n)) (x : V (Fin n)) :
    0 ≤ term T v z x := mul_nonneg (abs_nonneg _) (Finset.prod_nonneg fun _ _ => gaussianPDFReal_nonneg _ _ _)

private theorem term_eq (T : V (Fin n) ≃L[ℝ] V (Fin n)) (v : ℝ≥0) (z : ZGrid (Fin n)) (x : V (Fin n)) :
    covol T * gauss n v (T.symm ((z:V (Fin n))+x)) = ENNReal.ofReal (term T v z x) :=
  (ENNReal.ofReal_mul (abs_nonneg _)).symm

private theorem basepoint (T : V (Fin n) ≃L[ℝ] V (Fin n)) (v : ℝ≥0) (hv : v ≠ 0) :
    ∃ b : V (Fin n), Summable (fun z : ZGrid (Fin n) => term T v z b) := by
  let ρ := primal (fun x => covol T * gauss n v (T.symm x))
  let H := haar (Fin n)
  haveI : IsProbabilityMeasure H := inferInstanceAs (IsProbabilityMeasure (Measure.pi fun _ : Fin n => AddCircle.haarAddCircle))
  haveI : IsProbabilityMeasure (wrapped (matrix T) v) := by
    apply isProbabilityMeasure_map
    exact (show Continuous (wrap (matrix T)) by unfold wrap; fun_prop).measurable.aemeasurable
  have hmass := congrArg (fun p : Measure (UnitAddTorus (Fin n)) => p univ) (BDDPrimalFold.gaussian n T v hv)
  have total : ∫⁻ x, ρ x ∂H = 1 := by
    simpa only [measure_univ,withDensity_apply _ MeasurableSet.univ,Measure.restrict_univ,ρ,H] using hmass.symm
  have m : Measurable ρ := by
    have heq : ρ = fun y => ⨆ s : Finset (ZGrid (Fin n)), ∑ z ∈ s,
        covol T * gauss n v (T.symm ((z:V (Fin n))+repr y)) :=
      funext fun y => ENNReal.tsum_eq_iSup_sum
    rw [heq]
    apply Measurable.iSup; intro s
    refine Finset.measurable_sum s fun z _ => ?_
    rw [show (fun y : UnitAddTorus (Fin n) => covol T * gauss n v (T.symm ((z:V (Fin n))+repr y))) =
        fun y => ENNReal.ofReal (term T v z (repr y)) from funext (fun y => term_eq T v z _)]
    apply ENNReal.measurable_ofReal.comp
    apply Measurable.comp (g:=term T v z)
    · unfold term gaussianPDFReal
      fun_prop
    · exact measurable_pi_iff.mpr fun i => measurable_subtype_coe.comp
        (((AddCircle.measurableEquivIco 1 0).measurable).comp (measurable_pi_apply i))
  obtain ⟨b,hb⟩ := (ae_lt_top m (by rw [total]; norm_num)).exists
  refine ⟨repr b,?_⟩
  let g := fun z : ZGrid (Fin n) => (⟨term T v z (repr b),term_nn T v z _⟩ : ℝ≥0)
  apply (ENNReal.tsum_coe_ne_top_iff_summable_coe (f:=g)).mp
  convert hb.ne using 2
  apply tsum_congr
  intro z
  calc
    _ = ENNReal.ofReal (term T v z (repr b)) := by
      exact (ENNReal.ofReal_eq_coe_nnreal (term_nn T v z _)).symm
    _ = _ := (term_eq T v z (repr b)).symm

private def normalizer (v : ℝ≥0) : ℝ := (Real.sqrt (2*Real.pi*(v:ℝ)))⁻¹
private def cmp (v : ℝ≥0) (D : ℝ) : ℝ := normalizer v * Real.exp (D^2/(2*v)) / normalizer (2*v)

private theorem compare_pdf (v : ℝ≥0) (hv : v ≠ 0) {D h : ℝ} (hh : |h| ≤ D) (u : ℝ) :
    gaussianPDFReal 0 v (u+h) ≤ cmp v D * gaussianPDFReal 0 (2*v) u := by
  have pos : 0 < (v:ℝ) := NNReal.coe_pos.mpr (pos_iff_ne_zero.mpr hv)
  have val : ((2*v : ℝ≥0):ℝ) = 2*(v:ℝ) := by norm_num
  have bound : -(u+h)^2/(2*v) ≤ D^2/(2*v) + -u^2/(2*(2*v)) := by
    have sq := pow_le_pow_left₀ (abs_nonneg h) hh 2
    rw [sq_abs] at sq
    calc
      _ ≤ (D^2 - u^2/2)/(2*(v:ℝ)) := div_le_div_of_nonneg_right (by nlinarith [sq_nonneg (u+2*h)]) (by positivity)
      _ = _ := by ring
  have norm_ne : normalizer (2*v) ≠ 0 := by unfold normalizer; rw [val]; positivity
  change normalizer v * Real.exp (-((u+h)-0)^2/(2*v)) ≤
    cmp v D * (normalizer (2*v) * Real.exp (-(u-0)^2/(2*(↑(2*v:ℝ≥0):ℝ))))
  rw [val,sub_zero,sub_zero,cmp,←mul_assoc,div_mul_cancel₀ _ norm_ne]
  rw [mul_assoc,←Real.exp_add]
  apply mul_le_mul_of_nonneg_left (Real.exp_le_exp.mpr bound)
  unfold normalizer; positivity

/-- The full positive definite (possibly sheared) primal Gaussian sum
is continuous in real coordinates, including at the boundary of the cube. -/
theorem continuous_lift (n : ℕ) (T : V (Fin n) ≃L[ℝ] V (Fin n)) (v : ℝ≥0) (hv : v ≠ 0) :
    Continuous (fun x : V (Fin n) => ∑' z : ZGrid (Fin n), covol T * gauss n v (T.symm ((z:V (Fin n))+x))) := by
  obtain ⟨b,hb⟩ := basepoint T (2*v) (mul_ne_zero (by norm_num) hv)
  rw [continuous_iff_continuousAt]
  intro x
  let D := ‖T.symm (x-b)‖+1
  let S := {y : V (Fin n) | ‖T.symm (y-b)‖ < D}
  have hopen : IsOpen S := isOpen_lt (by fun_prop) continuous_const
  have hx : x ∈ S := by change ‖T.symm (x-b)‖ < ‖T.symm (x-b)‖+1; linarith
  have majorant (z : ZGrid (Fin n)) (y : V (Fin n)) (hy : y ∈ S) :
      ‖term T v z y‖ ≤ cmp v D ^ n * term T (2*v) z b := by
    have hi (i : Fin n) := compare_pdf v hv ((norm_le_pi_norm (T.symm (y-b)) i).trans hy.le) (T.symm ((z:V (Fin n))+b) i)
    have eq : T.symm ((z:V (Fin n))+b)+T.symm (y-b) = T.symm ((z:V (Fin n))+y) := by rw [←map_add]; abel_nf
    have prod : (∏ j : Fin n, gaussianPDFReal 0 v (T.symm ((z:V (Fin n))+b) j + T.symm (y-b) j)) ≤
        ∏ j : Fin n, cmp v D * gaussianPDFReal 0 (2*v) (T.symm ((z:V (Fin n))+b) j) := by
      have hle : ∀ s : Finset (Fin n),
          (∏ j ∈ s, gaussianPDFReal 0 v (T.symm ((z:V (Fin n))+b) j + T.symm (y-b) j)) ≤
          ∏ j ∈ s, cmp v D * gaussianPDFReal 0 (2*v) (T.symm ((z:V (Fin n))+b) j) := by
        intro s; classical
        induction s using Finset.induction_on with
        | empty => simp
        | insert a s ha ih =>
          rw [Finset.prod_insert ha, Finset.prod_insert ha]
          exact mul_le_mul (hi a) ih
            (Finset.prod_nonneg fun j _ => gaussianPDFReal_nonneg 0 v _)
            ((gaussianPDFReal_nonneg 0 v _).trans (hi a))
      exact hle Finset.univ
    rw [Real.norm_eq_abs,abs_of_nonneg (term_nn _ _ _ _)]
    unfold term
    rw [←eq]
    simpa only [Pi.add_apply,Finset.prod_mul_distrib,Finset.prod_const,Finset.card_univ,Fintype.card_fin,
      mul_left_comm] using mul_le_mul_of_nonneg_left prod (abs_nonneg (LinearMap.det T.toLinearMap)⁻¹)
  have hs := hb.mul_left (cmp v D^n)
  have series : ContinuousOn (fun y => ∑' z : ZGrid (Fin n), term T v z y) S :=
    continuousOn_tsum (fun z => (show Continuous (term T v z) by unfold term gaussianPDFReal; fun_prop).continuousOn) hs majorant
  have eq (y : V (Fin n)) (hy : y ∈ S) :
      ∑' z : ZGrid (Fin n), covol T * gauss n v (T.symm ((z:V (Fin n))+y)) =
        ENNReal.ofReal (∑' z : ZGrid (Fin n), term T v z y) := by
    simp only [term_eq]
    apply (ENNReal.ofReal_tsum_of_nonneg (fun z => term_nn T v z y) _).symm
    apply hs.of_norm_bounded
    intro z
    exact majorant z y hy
  exact ((ENNReal.continuous_ofReal.comp_continuousOn series).congr (fun y hy => eq y hy)).continuousAt (hopen.mem_nhds hx)

end
end Frodo.Security.Lattice.BDDPrimalContinuity

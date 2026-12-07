import SecurityProofs.Lattice.WrappedDensity
import SecurityProofs.Lattice.Product
import Mathlib.Algebra.Module.ZLattice.Basic
import Mathlib.MeasureTheory.Integral.IntervalIntegral.Periodic
import Mathlib.MeasureTheory.Measure.Lebesgue.Basic

/-! Fold a positive Lebesgue density onto the coordinate torus by summing
its actual translates. Use a physical basis through a linear change of
variables, including its determinant. -/
namespace Frodo.Security.Lattice.BDDPrimalFold
open MeasureTheory Set ProbabilityTheory BDDGaussianFourier
open scoped ENNReal NNReal BigOperators
noncomputable section
set_option linter.unusedSectionVars false
variable {d : Type} [Fintype d] [DecidableEq d]
abbrev V (d : Type) := d → ℝ
abbrev ZGrid (d : Type) [Fintype d] [DecidableEq d] := Submodule.span ℤ (Set.range (Pi.basisFun ℝ d))
def cube (d : Type) := Set.univ.pi (fun _ : d => Ico (0:ℝ) 1)
def project (x : V d) : UnitAddTorus d := fun i => (x i : UnitAddCircle)
def repr (y : UnitAddTorus d) : V d := fun i => (AddCircle.measurableEquivIco 1 0 (y i)).val
def primal (f : V d → ℝ≥0∞) (y : UnitAddTorus d) : ℝ≥0∞ :=
  ∑' z : ZGrid d, f ((z:V d) + repr y)

private theorem repr_meas : Measurable (repr (d:=d)) :=
  measurable_pi_iff.mpr fun i => measurable_subtype_coe.comp (((AddCircle.measurableEquivIco 1 0).measurable).comp (measurable_pi_apply i))

private theorem project_meas : Measurable (project (d:=d)) :=
  measurable_pi_iff.mpr fun i => AddCircle.measurable_mk'.comp (measurable_pi_apply i)

private theorem repr_proj (x : V d) (hx : x ∈ cube d) : repr (project x) = x := by
  funext i
  have h : x i ∈ Ico 0 (0+(1:ℝ)) := by simpa using hx i (mem_univ i)
  exact congrArg Subtype.val ((AddCircle.measurableEquivIco 1 0).apply_symm_apply ⟨x i,h⟩)

private theorem project_shift (z : ZGrid d) (x : V d) : project ((z:V d)+x) = project x := by
  let q : V d →+ UnitAddTorus d :=
    { toFun := project
      map_zero' := by ext; simp [project]
      map_add' := fun x y => by ext; simp [project,AddCircle.coe_add] }
  have le : ZGrid d ≤ LinearMap.ker q.toIntLinearMap := by
    apply Submodule.span_le.mpr
    rintro _ ⟨i,rfl⟩
    change project (Pi.basisFun ℝ d i) = 0
    ext j
    by_cases eq : i=j
    · subst j; simp [project,Pi.basisFun_apply,AddCircle.coe_period]
    · simp [project,Pi.basisFun_apply,Pi.single_eq_of_ne (Ne.symm eq)]
  exact (q.map_add (z : V d) x).trans (by rw [show q (z:V d) = 0 from le z.property,zero_add]; rfl)

private theorem haar_project : MeasurePreserving (project (d:=d)) (volume.restrict (cube d)) (haar d) := by
  have each (_ : d) : MeasurePreserving (fun x : ℝ => (x:UnitAddCircle))
      (volume.restrict (Ico 0 1)) AddCircle.haarAddCircle := by
    have h := UnitAddCircle.measurePreserving_mk 0
    have hr : (volume : Measure ℝ).restrict (Ico 0 1) = volume.restrict (Ioc 0 1) :=
      Measure.restrict_congr_set Ico_ae_eq_Ioc
    rw [hr]
    simpa only [zero_add,AddCircle.volume_eq_smul_haarAddCircle,ENNReal.ofReal_one,one_smul] using h
  have h := measurePreserving_pi _ _ each
  change MeasurePreserving project
    ((Measure.pi fun _ : d => (volume : Measure ℝ)).restrict (Set.univ.pi fun _ : d => Ico 0 1))
    (Measure.pi fun _ : d => AddCircle.haarAddCircle)
  rw [Measure.restrict_pi_pi]
  exact h

/-- This identity of measures computes the periodization by the primal
integer translates, including noncompactly supported and unbounded
nonnegative densities. -/
theorem fold (f : V d → ℝ≥0∞) (hf : Measurable f) :
    (volume.withDensity f).map project = (haar d).withDensity (primal f) := by
  classical
  ext S hS
  have sub : MeasurableSet (project ⁻¹' S) := project_meas hS
  let a := (project ⁻¹' S).indicator f
  have hm : Measurable a := hf.indicator sub
  have fd := ZSpan.isAddFundamentalDomain (Pi.basisFun ℝ d) (volume : Measure (V d))
  rw [ZSpan.fundamentalDomain_pi_basisFun] at fd
  letI : MeasurableVAdd (ZGrid d) (V d) :=
    { measurable_const_vadd := fun z => measurable_const.add measurable_id
      measurable_vadd_const := fun x => measurable_subtype_coe.add measurable_const }
  letI : VAddInvariantMeasure (ZGrid d) (V d) volume :=
    ⟨fun z _ hS => (measurePreserving_add_left volume (z:V d)).measure_preimage hS.nullMeasurableSet⟩
  have fold := fd.lintegral_eq_tsum'' a
  change (∫⁻ x, a x) = ∑' z : ZGrid d, ∫⁻ x in cube d, a ((z:V d)+x) at fold
  rw [Measure.map_apply project_meas hS,withDensity_apply _ sub,←lintegral_indicator sub]
  have layer (z : ZGrid d) : Measurable (fun x : V d => a ((z:V d)+x)) := hm.comp (measurable_const.add measurable_id)
  rw [fold,←lintegral_tsum (fun z => (layer z).aemeasurable)]
  have mp := haar_project (d:=d)
  have meas : Measurable (primal f) := by
    have heq : primal f = fun y => ⨆ s : Finset (ZGrid d), ∑ z ∈ s, f ((z : V d) + repr y) :=
      funext fun y => ENNReal.tsum_eq_iSup_sum
    rw [heq]
    exact Measurable.iSup fun s => Finset.measurable_sum s fun z _ =>
      hf.comp (measurable_const.add repr_meas)
  rw [withDensity_apply _ hS,←lintegral_indicator hS,←mp.map_eq,lintegral_map (meas.indicator hS) mp.measurable]
  apply lintegral_congr_ae
  filter_upwards [ae_restrict_mem (MeasurableSet.univ_pi (fun _ : d => measurableSet_Ico))] with x hx
  by_cases h : project x ∈ S
  · have e (z : ZGrid d) : a ((z:V d)+x) = f ((z:V d)+x) :=
      indicator_of_mem (show (z:V d)+x ∈ project ⁻¹' S by simpa only [mem_preimage,project_shift] using h) _
    simp only [e,indicator_of_mem h,primal,repr_proj x hx]
  · have e (z : ZGrid d) : a ((z:V d)+x) = 0 :=
      Set.indicator_of_notMem (show (z:V d)+x ∉ project ⁻¹' S by simpa only [mem_preimage,project_shift] using h) _
    simp only [e,tsum_zero,Set.indicator_of_notMem h]

/-- A physical basis has inverse coordinate map T. Its fundamental volume
appears as the inverse absolute determinant of T. -/
def covol (T : V d ≃L[ℝ] V d) : ℝ≥0∞ :=
  ENNReal.ofReal |(LinearMap.det T.toLinearMap)⁻¹|

private theorem transport (T : V d ≃L[ℝ] V d) (f : V d → ℝ≥0∞) (hf : Measurable f) :
    (volume.withDensity f).map T = volume.withDensity (fun x => covol T * f (T.symm x)) := by
  have hmap : (volume.withDensity f).map T = (volume.map T).withDensity (f ∘ T.symm) := by
    ext S hs
    rw [Measure.map_apply T.continuous.measurable hs,withDensity_apply _ (T.continuous.measurable hs),
      withDensity_apply _ hs,←lintegral_indicator hs,lintegral_map ((hf.comp T.symm.continuous.measurable).indicator hs) T.continuous.measurable,
      ←lintegral_indicator (T.continuous.measurable hs)]
    congr 1; funext x; by_cases mem : T x ∈ S <;> simp [mem]
  have hv : (volume : Measure (V d)).map T = covol T • volume :=
    Real.map_linearMap_volume_pi_eq_smul_volume_pi (f:=T.toLinearMap) T.toLinearEquiv.isUnit_det'.ne_zero
  rw [hmap,hv,withDensity_smul_measure]
  exact (withDensity_smul (μ:=volume) (covol T) (hf.comp T.symm.continuous.measurable)).symm

theorem fold_basis (T : V d ≃L[ℝ] V d) (f : V d → ℝ≥0∞) (hf : Measurable f) :
    (volume.withDensity f).map (fun x => project (T x)) =
      (haar d).withDensity (primal (fun x => covol T * f (T.symm x))) := by
  change (volume.withDensity f).map (project ∘ T) = _
  rw [← Measure.map_map project_meas T.continuous.measurable,transport T f hf]
  exact fold _ (measurable_const.mul (hf.comp T.symm.continuous.measurable))

def matrix (T : V d ≃L[ℝ] V d) := LinearMap.toMatrix' T.toLinearMap

private theorem wrap_eq (T : V d ≃L[ℝ] V d) : wrap (matrix T) = fun x => project (T x) := by
  funext x
  apply congrArg project
  change Matrix.toLin' (LinearMap.toMatrix' T.toLinearMap) x = T x
  rw [Matrix.toLin'_toMatrix']; rfl

def gauss (n : ℕ) (v : ℝ≥0) (x : V (Fin n)) : ℝ≥0∞ :=
  ENNReal.ofReal (∏ i, gaussianPDFReal 0 v (x i))

private theorem iid (n : ℕ) (v : ℝ≥0) (hv : v ≠ 0) :
    (Measure.pi fun _ : Fin n => gaussianReal 0 v) = volume.withDensity (gauss n v) := by
  have one : gaussianReal 0 v = BDDProduct.weighted volume (gaussianPDFReal 0 v) := gaussianReal_of_var_ne_zero 0 hv
  rw [one,BDDProduct.pi_weighted volume (gaussianPDFReal 0 v) (integrable_gaussianPDFReal 0 v) (gaussianPDFReal_nonneg 0 v)]
  rfl

/-- The actual wrapped Gaussian measure has the translated primal sum
as a density under normalized Haar for every invertible real matrix. -/
theorem gaussian (n : ℕ) (T : V (Fin n) ≃L[ℝ] V (Fin n)) (v : ℝ≥0) (hv : v ≠ 0) :
    wrapped (matrix T) v =
      (haar (Fin n)).withDensity (primal (fun x => covol T * gauss n v (T.symm x))) := by
  rw [wrapped,wrap_eq,iid n v hv]
  exact fold_basis T _ (ENNReal.measurable_ofReal.comp (Finset.measurable_prod _ (fun i _ =>
    (measurable_gaussianPDFReal 0 v).comp (measurable_pi_apply i))))

end
end Frodo.Security.Lattice.BDDPrimalFold

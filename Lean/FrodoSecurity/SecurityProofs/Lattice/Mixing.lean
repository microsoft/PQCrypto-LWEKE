import SecurityProofs.Lattice.Wrapped
import SecurityProofs.Lattice.Separable
import SecurityProofs.Lattice.Decision

/-! The large-width Gaussian oracle approaches the actual null response
law after rounding, uniformly in every secret-dependent LWE phase. -/
namespace Frodo.Security.Lattice.BDDMixing
open MeasureTheory Set
open scoped ENNReal
noncomputable section

private theorem periodic (q : ℕ) : Function.Periodic (discretize q) 1 := by
  intro x
  simpa using discretize_periodic q x (1:ℤ)

def quantize (q : ℕ) : UnitAddCircle → ZMod q := (periodic q).lift

theorem quantize_measurable (q : ℕ) : Measurable (quantize q) := by
  let e := AddCircle.measurableEquivIoc 1 0
  have h (t : UnitAddCircle) : ((e t : ℝ) : UnitAddCircle) = t := e.symm_apply_apply t
  have eq : quantize q = fun t => discretize q (e t) := by
    funext t
    conv_lhs => rw [←h t]
    rfl
  rw [eq]
  exact (discretize_measurable q).comp (measurable_subtype_coe.comp e.measurable)

/-- Uniform residues are the quantization of Haar measure on the unit circle. -/
theorem quantize_uniform (q : ℕ) [NeZero q] : MeasurePreserving (quantize q) volume (residueUniform q) := by
  have endpoints : edge q 0 + 1 = edge q q := by
    have hq : (q:ℝ) ≠ 0 := by exact_mod_cast NeZero.ne q
    unfold edge
    push_cast
    field_simp [hq]
    ring
  have hbase : BDDWrapped.base (edge q 0) = torusUniform q := by
    rw [BDDWrapped.base,endpoints,torusUniform,domain]
    exact Measure.restrict_congr_set Ico_ae_eq_Ioc.symm
  have mp := AddCircle.measurePreserving_mk (1:ℝ) (edge q 0)
  change MeasurePreserving _ (BDDWrapped.base _) volume at mp
  rw [hbase] at mp
  refine ⟨quantize_measurable q,?_⟩
  rw [←mp.map_eq,Measure.map_map (quantize_measurable q) mp.measurable]
  exact (discretize_uniform q).map_eq

/-- For arbitrary fixed LWE phases, the actual joint rounded Gaussian
responses are within m times the nonzero dual Gaussian tail of iid uniform.
All ties use the rounding convention from Frodo Definition 14. -/
theorem fixed_signal_gap (q m : ℕ) [NeZero q] {s : ℝ} (hs : 0 < s)
    (phase : Fin m → ZMod q) (A : Set (Fin m → ZMod q)) :
    |(Measure.pi (fun _ : Fin m => gaussian s)).real
        ((fun x i => phase i + (round ((q:ℝ)*x i) : ZMod q)) ⁻¹' A)
      - (Measure.pi (fun _ : Fin m => residueUniform q)).real A| ≤ m*BDDRankOne.dualTail (s^2) := by
  letI : IsProbabilityMeasure (residueUniform q) := inferInstanceAs (IsProbabilityMeasure (PMF.uniformOfFintype (ZMod q)).toMeasure)
  let shift := fun i : Fin m => (((phase i).val : ℝ)/q : ℝ)
  let decode := fun (i : Fin m) (x : UnitAddCircle) => quantize q ((shift i : UnitAddCircle)+x)
  have hA : MeasurableSet A := A.toFinite.measurableSet
  have dec (i : Fin m) : MeasurePreserving (decode i) volume (residueUniform q) :=
    (quantize_uniform q).comp (measurePreserving_add_left volume (shift i : UnitAddCircle))
  have U := measurePreserving_pi (fun _ : Fin m => (volume : Measure UnitAddCircle))
    (fun _ : Fin m => residueUniform q) dec
  let E := (fun x : Fin m → UnitAddCircle => fun i => decode i (x i)) ⁻¹' A
  have em : MeasurableSet E := U.measurable hA
  have wrap (i : Fin m) : MeasurePreserving ((↑) : ℝ → UnitAddCircle) (gaussian s) ((gaussian s).map _) :=
    ⟨AddCircle.measurable_mk',rfl⟩
  have P := measurePreserving_pi (fun _ : Fin m => gaussian s)
    (fun _ : Fin m => (gaussian s).map ((↑) : ℝ → UnitAddCircle)) wrap
  have round_eq (x : ℝ) (i : Fin m) : decode i (x : UnitAddCircle) = phase i + (round ((q:ℝ)*x) : ZMod q) := by
    change discretize q (shift i + x) = _
    simpa only [shift,Int.cast_natCast,ZMod.natCast_zmod_val] using discretize_signal q ((phase i).val : ℤ) x
  have Eeq : (fun x : Fin m → ℝ => fun i => (x i : UnitAddCircle)) ⁻¹' E =
      (fun x i => phase i + (round ((q:ℝ)*x i) : ZMod q)) ⁻¹' A := by
    ext x
    change (fun i => decode i ((x i : ℝ) : UnitAddCircle)) ∈ A ↔ _
    simp only [round_eq,mem_preimage]
  have p := P.measure_preimage em.nullMeasurableSet
  rw [Eeq] at p
  rw [measureReal_def,measureReal_def,p,←U.measure_preimage hA.nullMeasurableSet]
  exact BDDWrapped.batch_uniform hs m E em

theorem fixed_signal_explicit (q m : ℕ) [NeZero q] {s : ℝ} (hs : 0 < s)
    (phase : Fin m → ZMod q) (A : Set (Fin m → ZMod q)) :
    |(Measure.pi (fun _ : Fin m => gaussian s)).real
        ((fun x i => phase i + (round ((q:ℝ)*x i) : ZMod q)) ⁻¹' A)
      - (Measure.pi (fun _ : Fin m => residueUniform q)).real A| ≤
        m * (2*Real.exp (-Real.pi*s^2)/(1-Real.exp (-Real.pi*s^2))) :=
  (fixed_signal_gap q m hs phase A).trans (mul_le_mul_of_nonneg_left
    (BDDSeparable.dual_le_geometric (sq_pos_of_pos hs)) (Nat.cast_nonneg _))
/-- Mixing for the rounded-LWE decision oracle itself, with uniform public
rows and a single uniform hidden secret shared by the batch. -/
theorem rounded_to_uniform (q n m : ℕ) [NeZero q] {s : ℝ} (hs : 0 < s) (A : Set (Input q n m (ZMod q))) :
    |BDDDecision.acceptance q n m s A -
      ((uniformLaw (Rows q n m)).prod (Measure.pi (fun _ : Fin m => residueUniform q))).real A| ≤
        m * (2*Real.exp (-Real.pi*s^2)/(1-Real.exp (-Real.pi*s^2))) := by
  letI : IsProbabilityMeasure (residueUniform q) := inferInstanceAs (IsProbabilityMeasure (PMF.uniformOfFintype (ZMod q)).toMeasure)
  let R := uniformLaw (Rows q n m)
  let K := uniformLaw (Fin n → ZMod q)
  let N := Measure.pi (fun _ : Fin m => roundedGaussian (s*q))
  let U := Measure.pi (fun _ : Fin m => residueUniform q)
  let E := integerSignal q n m ⁻¹' A
  have hE : MeasurableSet E := Set.Countable.measurableSet (Set.to_countable _)
  have hA : MeasurableSet A := A.toFinite.measurableSet
  apply BDDDecision.compare_sections R (K.prod N) U E hE A hA
  intro a
  let B := Prod.mk a ⁻¹' A
  have hb : MeasurableSet B := measurable_prodMk_left hA
  let T : Set ((Fin n → ZMod q) × (Fin m → ZMod q)) := univ ×ˢ B
  have ht : MeasurableSet T := MeasurableSet.univ.prod hb
  have flat : (K.prod U).real T = U.real B := by simp [T,measureReal_def,Measure.prod_prod]
  change |(K.prod N).real _ - U.real B| ≤ _
  rw [←flat]
  apply BDDDecision.compare_sections K N U _ (measurable_prodMk_left hE) T ht
  intro key
  let phase := fun i => dot (a i) key
  let C := (fun z : Fin m → ℤ => fun i => phase i + (z i : ZMod q)) ⁻¹' B
  have hC : MeasurableSet C := Set.Countable.measurableSet (Set.to_countable _)
  have pr := measurePreserving_pi (fun _ : Fin m => gaussian s) (fun _ : Fin m => roundedGaussian (s*q))
    (fun _ => scale_and_round q s)
  have h := fixed_signal_explicit q m hs phase B
  have p := congrArg ENNReal.toReal (pr.measure_preimage hC.nullMeasurableSet)
  change (Measure.pi (fun _ : Fin m => gaussian s)).real
    ((fun x i => phase i+(round ((q:ℝ)*x i) : ZMod q)) ⁻¹' B) = N.real C at p
  rw [p] at h
  change |N.real C-U.real (Prod.mk key ⁻¹' T)| ≤ _
  have eq : Prod.mk key ⁻¹' T = B := by ext y; simp [T]
  rwa [eq]


end
end Frodo.Security.Lattice.BDDMixing

import SecurityProofs.Lattice.FullRadius
import Mathlib.Algebra.BigOperators.Fin

/-! Splitting off the public designs of extra rows gives fresh
uniform randomness independent of the decision instance. Labels of the
extra rows are discarded. The original m labels retain their common secret. -/
namespace Frodo.Security.Lattice.BDDRandomRows
open MeasureTheory
noncomputable section

def head (m t : ℕ) {X : Type*} (v : Fin (m+t) → X) (i : Fin m) := v (i.castAdd t)
def tail (m t : ℕ) {X : Type*} (v : Fin (m+t) → X) (i : Fin t) := v (i.natAdd m)

private theorem split_pi {X : Type*} [MeasurableSpace X] (m t : ℕ) (μ : Measure X) [IsProbabilityMeasure μ] :
    MeasurePreserving (fun v : Fin (m+t) → X => (head m t v,tail m t v)) (Measure.pi fun _ => μ)
      ((Measure.pi fun _ : Fin m => μ).prod (Measure.pi fun _ : Fin t => μ)) := by
  have idx := measurePreserving_piCongrLeft (fun _ : Fin (m+t) => μ)
    (finSumFinEquiv : Fin m ⊕ Fin t ≃ Fin (m+t))
  have split := measurePreserving_sumPiEquivProdPi (fun _ : Fin m ⊕ Fin t => μ)
  exact split.comp idx.symm

private theorem first_pi {X : Type*} [MeasurableSpace X] (m t : ℕ) (μ : Measure X) [IsProbabilityMeasure μ] :
    MeasurePreserving (head m t) (Measure.pi fun _ => μ) (Measure.pi fun _ : Fin m => μ) := by
  let a := Measure.pi fun _ : Fin m => μ
  let b := Measure.pi fun _ : Fin t => μ
  have fst : MeasurePreserving Prod.fst (a.prod b) a := ⟨measurable_fst,by simp⟩
  exact fst.comp (split_pi m t μ)

private theorem public_split (q n m t : ℕ) [NeZero q] :
    MeasurePreserving (fun x : Rows q n (m+t) => (tail m t x,head m t x)) (uniformLaw (Rows q n (m+t)))
      ((uniformLaw (Rows q n t)).prod (uniformLaw (Rows q n m))) := by
  have split := split_pi m t (uniformLaw (Fin n → ZMod q))
  simp only [BDDRowIdeal.uniform_rows] at split
  exact Measure.measurePreserving_swap.comp split

def split (q n m t : ℕ) (x : Input q n (m+t) (ZMod q)) : Rows q n t × Input q n m (ZMod q) :=
  (tail m t x.1,head m t x.1,head m t x.2)

def signal (q n m : ℕ) [NeZero q] (α : ℝ) : Measure (Input q n m (ZMod q)) :=
  (integerTapesLaw q n m (α*q)).map (integerSignal q n m)
def noise (q n m : ℕ) [NeZero q] : Measure (Input q n m (ZMod q)) :=
  (uniformLaw (Rows q n m)).prod (Measure.pi fun _ : Fin m => residueUniform q)

instance integer_probability (q n m : ℕ) [NeZero q] (s : ℝ) : IsProbabilityMeasure (integerTapesLaw q n m s) := by
  unfold integerTapesLaw; infer_instance

instance signal_probability_law (q n m : ℕ) [NeZero q] (α : ℝ) : IsProbabilityMeasure (signal q n m α) :=
  isProbabilityMeasure_map Measurable.of_discrete.aemeasurable

instance noise_probability (q n m : ℕ) [NeZero q] : IsProbabilityMeasure (noise q n m) := by
  letI : IsProbabilityMeasure (residueUniform q) := inferInstanceAs (IsProbabilityMeasure (PMF.uniformOfFintype (ZMod q)).toMeasure)
  unfold noise; infer_instance

theorem split_signal (q n m t : ℕ) [NeZero q] (α : ℝ) :
    MeasurePreserving (split q n m t) (signal q n (m+t) α)
      ((uniformLaw (Rows q n t)).prod (signal q n m α)) := by
  let U := uniformLaw (Rows q n t)
  let V := uniformLaw (Rows q n m)
  let S := uniformLaw (Fin n → ZMod q)
  let G := roundedGaussian (α*q)
  let E := Measure.pi fun _ : Fin m => G
  let pre := (public_split q n m t).prod ((MeasurePreserving.id S).prod (first_pi m t G))
  let state := (measurePreserving_prodAssoc U V (S.prod E)).comp pre
  have ms : Measurable (integerSignal q n m) := Measurable.of_discrete
  have obs : MeasurePreserving (integerSignal q n m) (integerTapesLaw q n m (α*q)) (signal q n m α) := ⟨ms,rfl⟩
  have tr := ((MeasurePreserving.id U).prod obs).comp state
  refine ⟨Measurable.of_discrete,?_⟩
  rw [signal,Measure.map_map Measurable.of_discrete Measurable.of_discrete]; exact tr.map_eq

theorem split_noise (q n m t : ℕ) [NeZero q] :
    MeasurePreserving (split q n m t) (noise q n (m+t))
      ((uniformLaw (Rows q n t)).prod (noise q n m)) := by
  letI : IsProbabilityMeasure (residueUniform q) := inferInstanceAs (IsProbabilityMeasure (PMF.uniformOfFintype (ZMod q)).toMeasure)
  let S := Measure.pi fun _ : Fin m => residueUniform q
  exact (measurePreserving_prodAssoc (uniformLaw (Rows q n t)) (uniformLaw (Rows q n m)) S).comp
    ((public_split q n m t).prod (first_pi m t (residueUniform q)))

theorem signal_probability (q n m : ℕ) [NeZero q] (α : ℝ) (A : Set (Input q n m (ZMod q))) :
    (signal q n m α).real A = BDDDecision.acceptance q n m α A := by
  rw [measureReal_def,signal,Measure.map_apply Measurable.of_discrete A.toFinite.measurableSet]
  rfl

/-- An arbitrary solver driven by uniform public design rows is exact,
without an averaging or coin-fixing loss. -/
theorem advantage (q n m t : ℕ) [NeZero q] (α : ℝ) (test : Set (Rows q n t × Input q n m (ZMod q))) :
  BDDDecision.acceptance q n (m+t) α (split q n m t ⁻¹' test) -
    BDDResponse.null q n (m+t) (split q n m t ⁻¹' test) =
    ((uniformLaw (Rows q n t)).prod (signal q n m α)).real test -
    ((uniformLaw (Rows q n t)).prod (noise q n m)).real test := by
  have h := test.toFinite.measurableSet
  rw [← signal_probability]
  change ((signal q n (m+t) α) _).toReal - ((noise q n (m+t)) _).toReal = _
  rw [(split_signal q n m t α).measure_preimage h.nullMeasurableSet,(split_noise q n m t).measure_preimage h.nullMeasurableSet]
  rfl

end
end Frodo.Security.Lattice.BDDRandomRows

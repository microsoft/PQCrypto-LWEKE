import SecurityProofs.Lattice.Lipschitz

/-! An unrestricted measurable decision rule can see the entire LWE instance,
including all random public coefficients and the labels for one common secret.
Integrating the Gaussian-width estimate over this randomness preserves it. -/
namespace Frodo.Security.Lattice.BDDDecision
open Set MeasureTheory
open scoped ENNReal
noncomputable section

private theorem section_real {X Y : Type*} [MeasurableSpace X] [MeasurableSpace Y]
    (μ : Measure X) (ν : Measure Y) [IsProbabilityMeasure ν] (S : Set (X × Y)) (hs : MeasurableSet S) :
    (μ.prod ν).real S = ∫ x, ν.real (Prod.mk x ⁻¹' S) ∂μ := by
  rw [measureReal_def,Measure.prod_apply hs]
  exact (integral_toReal (measurable_measure_prodMk_left hs).aemeasurable
    (Filter.Eventually.of_forall (fun x => measure_lt_top ν _))).symm

private theorem section_integrable {X Y : Type*} [MeasurableSpace X] [MeasurableSpace Y]
    (μ : Measure X) [IsProbabilityMeasure μ] (κ : Measure Y) [IsProbabilityMeasure κ]
    {S : Set (X × Y)} (hS : MeasurableSet S) : Integrable (fun x : X => κ.real (Prod.mk x ⁻¹' S)) μ := by
  apply (integrable_const (1:ℝ)).mono' (measurable_measure_prodMk_left (ν:=κ) hS).ennreal_toReal.aestronglyMeasurable
  exact Filter.Eventually.of_forall fun x => by
    rw [Real.norm_eq_abs,abs_of_nonneg ENNReal.toReal_nonneg]
    apply measureReal_le_one

/-- Conditional comparison permits different second-stage output spaces and
different acceptance events, with exactly the same first-stage distribution. -/
theorem compare_sections {X Y Z : Type*} [MeasurableSpace X] [MeasurableSpace Y] [MeasurableSpace Z]
    (μ : Measure X) [IsProbabilityMeasure μ] (ν : Measure Y) (η : Measure Z)
    [IsProbabilityMeasure ν] [IsProbabilityMeasure η] (S : Set (X × Y)) (hS : MeasurableSet S)
    (T : Set (X × Z)) (hT : MeasurableSet T) {δ : ℝ}
    (close : ∀ x, |ν.real (Prod.mk x ⁻¹' S)-η.real (Prod.mk x ⁻¹' T)| ≤ δ) :
    |(μ.prod ν).real S-(μ.prod η).real T| ≤ δ := by
  have sf := section_integrable μ ν hS
  have tf := section_integrable μ η hT
  rw [section_real _ _ S hS,section_real _ _ T hT,←integral_sub sf tf]
  calc
    _ ≤ _ := abs_integral_le_integral_abs
    _ ≤ ∫ _ : X, δ ∂μ := integral_mono (sf.sub tf).abs (integrable_const _) close
    _ = _ := by simp

/-- Appending independent random data from the same law preserves a bound
uniform over all measurable decision events. -/
theorem add_randomness {X Y : Type*} [MeasurableSpace X] [MeasurableSpace Y]
    (μ : Measure X) [IsProbabilityMeasure μ] (ν η : Measure Y) [IsProbabilityMeasure ν] [IsProbabilityMeasure η]
    {δ : ℝ} (close : ∀ s : Set Y, MeasurableSet s → |ν.real s-η.real s| ≤ δ)
    (S : Set (X × Y)) (hS : MeasurableSet S) : |(μ.prod ν).real S - (μ.prod η).real S| ≤ δ :=
  compare_sections μ ν η S hS S hS (fun _ => close _ (measurable_prodMk_left hS))

/-- The Gaussian-width perturbation bound for the exact public-row,
uniform-secret, independent-error law already used by the lattice reduction. -/
theorem tapes_lipschitz {V : Type*} [NormedAddCommGroup V] (q n m : ℕ) [NeZero q]
    (r s t h : ℝ) (hs : 0 < s) (hh : 0 ≤ h) (v : V) (S : Set (Tapes q n m)) (hS : MeasurableSet S) :
    let width := fun k => Real.sqrt (BDDKernel.variance (Real.exp k*r) s v)
    |(realTapesLaw q n m (width t)).real S - (realTapesLaw q n m (width (t+h))).real S| ≤ (m:ℝ)*h := by
  apply add_randomness (uniformLaw (Rows q n m)) _ _ _ S hS
  intro U hU
  apply add_randomness (uniformLaw (Fin n → ZMod q)) _ _ _ U hU
  exact BDDLipschitz.query_lipschitz r s t h hs hh v m

/-- At each log scale this is the acceptance probability of the given
tester on the concrete rounded LWE distribution. -/
def acceptance (q n m : ℕ) [NeZero q] (width : ℝ) (A : Set (Input q n m (ZMod q))) : ℝ :=
  (integerTapesLaw q n m (width*q)).real (integerSignal q n m ⁻¹' A)

theorem rounded_lipschitz {V : Type*} [NormedAddCommGroup V] (q n m : ℕ) [NeZero q]
    (r s t h : ℝ) (hs : 0 < s) (hh : 0 ≤ h) (v : V) (A : Set (Input q n m (ZMod q))) :
    let width := fun k => Real.sqrt (BDDKernel.variance (Real.exp k*r) s v)
    |acceptance q n m (width t) A - acceptance q n m (width (t+h)) A| ≤ (m:ℝ)*h := by
  let S := (fun x => roundInput q n m (torusSignal q n m x)) ⁻¹' A
  have round_meas : Measurable (fun x : ℝ => round ((q:ℝ)*x)) := by
    simp only [round_eq]
    exact Int.measurable_floor.comp ((measurable_const.mul measurable_id).add measurable_const)
  let tape := fun x : Tapes q n m => (x.1,x.2.1,fun i => round ((q:ℝ)*x.2.2 i))
  have hm : Measurable tape := by
    refine measurable_fst.prodMk ((measurable_fst.comp measurable_snd).prodMk (measurable_pi_lambda ?_))
    intro i
    exact round_meas.comp ((measurable_pi_apply i).comp (measurable_snd.comp measurable_snd))
  have eq (x : Tapes q n m) : roundInput q n m (torusSignal q n m x) = integerSignal q n m (tape x) :=
    roundInput_signal q n m x
  have hS : MeasurableSet S := by
    have isInt : MeasurableSet (integerSignal q n m ⁻¹' A) := Set.Countable.measurableSet (Set.to_countable _)
    exact (show S = tape ⁻¹' (integerSignal q n m ⁻¹' A) by ext x; exact congrArg (· ∈ A) (eq x) |>.to_iff) ▸ hm isInt
  let width := fun k => Real.sqrt (BDDKernel.variance (Real.exp k*r) s v)
  have difference : acceptance q n m (width t) A - acceptance q n m (width (t+h)) A =
      (realTapesLaw q n m (width t)).real S - (realTapesLaw q n m (width (t+h))).real S := by
    have h1 := gaussian_dlwe_advantage q n m (width t) A
    have h2 := gaussian_dlwe_advantage q n m (width (t+h)) A
    dsimp only [acceptance,Measure.real,S]
    linarith only [h1,h2]
  change |acceptance q n m (width t) A - acceptance q n m (width (t+h)) A| ≤ _
  rw [difference]
  exact tapes_lipschitz q n m r s t h hs hh v S hS

end
end Frodo.Security.Lattice.BDDDecision

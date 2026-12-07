import SecurityProofs.Lattice.Lipschitz

/-! Exact likelihood of a discrete sample accompanied by independent
one-dimensional Gaussian noise. The first output is the sample's residue
and the second is the sum of the scalar noise and its projected location. -/
namespace Frodo.Security.Lattice.BDDRowLaw
open MeasureTheory ProbabilityTheory Set
open scoped ENNReal NNReal
noncomputable section

variable {I A : Type*} [MeasurableSpace I] [MeasurableSingletonClass I] [Countable I]
variable [MeasurableSpace A] [MeasurableSingletonClass A]

def observe (p : PMF I) (row : I → A) (location : I → ℝ) (s : ℝ) : Measure (A × ℝ) :=
  (p.toMeasure.prod (gaussian s)).map (fun x => (row x.1,location x.1 + x.2))

omit [MeasurableSingletonClass A] in
private theorem measurable_output (row : I → A) (location : I → ℝ) :
    Measurable (fun x : I × ℝ => (row x.1,location x.1 + x.2)) :=
  ((Measurable.of_discrete (f:=row)).comp measurable_fst).prodMk
    (((Measurable.of_discrete (f:=location)).comp measurable_fst).add measurable_snd)

instance (p : PMF I) (row : I → A) (location : I → ℝ) (s : ℝ) :
    IsProbabilityMeasure (observe p row location s) :=
  isProbabilityMeasure_map (measurable_output row location).aemeasurable

private theorem shift_lintegral (s : ℝ) (hs : 0 < s) (z : ℝ) (F : ℝ → ℝ≥0∞) (hF : Measurable F) :
    ∫⁻ e, F (z+e) ∂gaussian s = ∫⁻ y, ENNReal.ofReal (BDDLipschitz.pdf s (y-z))*F y := by
  let v : ℝ≥0 := ⟨s^2/(2*Real.pi),by positivity⟩
  have hv : v ≠ 0 := by
    apply ne_of_gt
    exact (show 0 < s^2/(2*Real.pi) by positivity)
  have pos := BDDLipschitz.pdf_eq hs
  have p (y : ℝ) : gaussianPDF z v y = ENNReal.ofReal (BDDLipschitz.pdf s (y-z)) := by
    rw [pos]
    change ENNReal.ofReal (gaussianPDFReal z v y) = ENNReal.ofReal (gaussianPDFReal 0 v (y-z))
    simp [gaussianPDFReal]
  rw [←lintegral_map (g := fun e : ℝ => z+e) hF (measurable_const.add measurable_id)]
  change (∫⁻ y, F y ∂(gaussianReal 0 v).map (z+·)) = _
  rw [gaussianReal_map_const_add,zero_add,gaussianReal_of_var_ne_zero _ hv,
    lintegral_withDensity_eq_lintegral_mul _ (measurable_gaussianPDF _ _) hF]
  simp only [Pi.mul_apply,p]

omit [MeasurableSingletonClass A] in
/-- Disintegrate the actual pushforward by the sampled lattice point.
Each term carries its exact, discrete probability and a translated density. -/
theorem integral (p : PMF I) (row : I → A) (location : I → ℝ) {s : ℝ} (hs : 0 < s)
    (F : A × ℝ → ℝ≥0∞) (hF : Measurable F) :
    ∫⁻ b, F b ∂observe p row location s =
      ∑' i, ∫⁻ y, (p i * ENNReal.ofReal (BDDLipschitz.pdf s (y-location i))) * F (row i,y) := by
  unfold observe
  rw [lintegral_map hF (measurable_output row location)]
  rw [lintegral_prod (fun b => F (row b.1,location b.1 + b.2)) ((hF.comp (measurable_output row location)).aemeasurable),lintegral_countable']
  apply tsum_congr
  intro i
  rw [PMF.toMeasure_apply_singleton _ _ (measurableSet_singleton _),
    shift_lintegral s hs (location i) (fun y => F (row i,y)) (hF.comp measurable_prodMk_left)]
  rw [mul_comm,←lintegral_const_mul' _ _ (p.apply_ne_top _)]
  apply lintegral_congr
  intro y
  ring

def ideal [Fintype A] [Nonempty A] (σ : ℝ) : Measure (A × ℝ) :=
  (PMF.uniformOfFintype A).toMeasure.prod (gaussian σ)

instance [Fintype A] [Nonempty A] (σ : ℝ) : IsProbabilityMeasure (ideal (A:=A) σ) := by
  unfold ideal; infer_instance

/-- A fiberwise calculation of the continuous likelihood is sufficient
for equality of the full row laws, on all measurable events. -/
theorem exact_law {Z : Type*} [Countable Z] [Fintype A] [Nonempty A]
    (p : PMF I) (row : I → A) (location : I → ℝ) (fiber : A × Z ≃ I)
    (index : ∀ a z, row (fiber (a,z)) = a) {s σ : ℝ} (hs : 0 < s) (hσ : 0 < σ)
    (L : A × ℝ → ℝ≥0∞) (hL : Measurable L)
    (localMass : ∀ a y, (∑' z, p (fiber (a,z))*ENNReal.ofReal (BDDLipschitz.pdf s (y-location (fiber (a,z))))) =
      (PMF.uniformOfFintype A) a * ENNReal.ofReal (BDDLipschitz.pdf σ y) * L (a,y)) :
    observe p row location s = (ideal (A:=A) σ).withDensity L := by
  apply Measure.ext_of_lintegral
  intro F hF
  rw [integral p row location hs F hF,←fiber.tsum_eq,ENNReal.tsum_prod']
  rw [lintegral_withDensity_eq_lintegral_mul _ hL hF]
  unfold ideal
  rw [lintegral_prod (L*F) ((hL.mul hF).aemeasurable),lintegral_countable']
  apply tsum_congr
  intro a
  rw [PMF.toMeasure_apply_singleton _ _ (measurableSet_singleton _),BDDLipschitz.gaussian_eq hσ]
  unfold BDDProduct.weighted
  rw [lintegral_withDensity_eq_lintegral_mul _ (g := fun y => (L*F) (a,y)) (by unfold BDDLipschitz.pdf; fun_prop)
    ((hL.mul hF).comp measurable_prodMk_left)]
  simp only [index,Pi.mul_apply]
  rw [mul_comm,←lintegral_const_mul' _ _ ((PMF.uniformOfFintype A).apply_ne_top _)]
  rw [←lintegral_tsum]
  · apply lintegral_congr
    intro y
    rw [ENNReal.tsum_mul_right,localMass]
    ring
  · intro z
    apply Measurable.aemeasurable
    unfold BDDLipschitz.pdf
    exact (measurable_const.mul (ENNReal.measurable_ofReal.comp (by fun_prop))).mul (hF.comp measurable_prodMk_left)

end
end Frodo.Security.Lattice.BDDRowLaw

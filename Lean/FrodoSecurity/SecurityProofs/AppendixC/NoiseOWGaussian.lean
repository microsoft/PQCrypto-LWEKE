import SecurityProofs.Shared.AdaptiveNoise
import SecurityProofs.Lattice.Definitions

/-! Positive rounded-Gaussian atoms and finite Table 3 support discharge the
absolute-continuity and moment-summability hypotheses of the noise change. -/
namespace Frodo.Security.NoiseOWGaussian
open AdaptiveNoise MeasureTheory ProbabilityTheory
open scoped Classical ENNReal NNReal
noncomputable section

def law (s : ℝ) : PMF ℤ := (Lattice.roundedGaussian s).toPMF

theorem atom_pos (s : ℝ) (hs : 0 < s) (x : ℤ) : 0 < law s x := by
  have hm : Measurable (round : ℝ → ℤ) := by
    change Measurable (fun y : ℝ => round y)
    simp only [round_eq]
    exact Int.measurable_floor.comp (measurable_id.add measurable_const)
  have hv : (⟨s^2/(2*Real.pi),by positivity⟩ : ℝ≥0) ≠ 0 := by
    have hp : 0 < s^2/(2*Real.pi) := by positivity
    exact ne_of_gt hp
  change 0 < (Lattice.gaussian s).map round {x}
  rw [Measure.map_apply hm (measurableSet_singleton x)]
  apply pos_iff_ne_zero.mpr; intro hz
  have hz' := gaussianReal_absolutelyContinuous' 0 hv hz
  have sub : Set.Ioo ((x:ℝ)-1/2) ((x:ℝ)+1/2) ⊆ (round : ℝ → ℤ) ⁻¹' {x} := by
    intro t ht
    change round t = x
    rw [round_eq,Int.floor_eq_iff]
    rcases ht with ⟨hl,hr⟩
    constructor <;> linarith
  have hzv := measure_mono_null sub hz'
  rw [Real.volume_Ioo] at hzv
  have hpos : 0 < ((x:ℝ)+1/2) - ((x:ℝ)-1/2) := by ring_nf; norm_num
  exact (ENNReal.ofReal_pos.mpr hpos).ne' hzv

theorem mass_pos (s : ℝ) (hs : 0 < s) (x : ℤ) : 0 < mass (law s) x :=
  ENNReal.toReal_pos (atom_pos s hs x).ne' ((law s).apply_ne_top x)

theorem moment_summable (p : Frodo.KEM.Profile) (Q : PMF ℤ) (a : ℝ) (ha : 1 < a) :
    Summable (fun x => mass Q x * (mass (signedLaw p) x / mass Q x) ^ a) := by
  let vals := Finset.univ.image (SamplerLaw.signed (SamplerLaw.level p))
  apply summable_of_ne_finset_zero (s:=vals)
  intro x hx
  have outside (i) : x ≠ SamplerLaw.signed (SamplerLaw.level p) i := by
    intro e
    exact hx (e ▸ Finset.mem_image_of_mem _ (Finset.mem_univ i))
  have hzero : signedLaw p x = 0 := by simp [signedLaw,PMF.map_apply,outside,fun i => (outside i).symm]
  simp [mass,hzero,Real.zero_rpow (by linarith : a ≠ 0)]

/-- Table 3 gives the standard deviation before rounding. -/
def sigma (p : Frodo.KEM.Profile) : ℝ :=
  match p.level with | .l640 => 28/10 | .l976 => 23/10 | .l1344 => 14/10

def order (p : Frodo.KEM.Profile) : ℝ :=
  match p.level with | .l640 => 200 | .l976 => 500 | .l1344 => 1000

def scale (p : Frodo.KEM.Profile) : ℝ := sigma p * Real.sqrt (2*Real.pi)

theorem scale_pos (p : Frodo.KEM.Profile) : 0 < scale p := by
  have pos : 0 < sigma p := by rcases p with ⟨l,v,g⟩; cases l <;> norm_num [sigma]
  unfold scale; positivity

theorem order_gt_one (p : Frodo.KEM.Profile) : 1 < order p := by
  rcases p with ⟨l,v,g⟩; cases l <;> norm_num [order]

/-- The lattice Gaussian width gives variance σ² for the Gaussian whose
integer rounding defines the target distribution. -/
theorem target_measure (p : Frodo.KEM.Profile) :
    (law (scale p)).toMeasure = (gaussianReal 0 ⟨(sigma p)^2, by positivity⟩).map round := by
  rw [law,Measure.toPMF_toMeasure]
  unfold Lattice.roundedGaussian Lattice.gaussian scale
  have h : (sigma p * Real.sqrt (2*Real.pi))^2/(2*Real.pi) = (sigma p)^2 := by
    rw [mul_pow,Real.sq_sqrt (by positivity),mul_div_cancel_right₀ _ (by positivity)]
  congr 2
  exact NNReal.eq h

/-- Each target atom is the Gaussian mass of its half-open rounding bin,
with the Table 3 variance. -/
theorem target_atom (p : Frodo.KEM.Profile) (x : ℤ) :
    law (scale p) x = gaussianReal 0 ⟨(sigma p)^2,by positivity⟩
      (Set.Ico ((x:ℝ)-1/2) ((x:ℝ)+1/2)) := by
  rw [← PMF.toMeasure_apply_singleton _ _ (measurableSet_singleton x),target_measure]
  have hm : Measurable (round : ℝ → ℤ) := by
    change Measurable (fun y : ℝ => round y)
    simp only [round_eq]
    exact Int.measurable_floor.comp (measurable_id.add measurable_const)
  rw [Measure.map_apply hm (measurableSet_singleton x)]
  apply congrArg _
  ext t
  change round t = x ↔ _ ≤ t ∧ t < _
  rw [round_eq,Int.floor_eq_iff]; constructor <;> intro h <;> constructor <;> linarith [h.1,h.2]

/-- All computations of the Table 3 Rényi moment reduce to the finite
image of the signed sampler, even though the target has infinite support. -/
theorem moment_finite (p : Frodo.KEM.Profile) (Q : PMF ℤ) (a : ℝ) (ha : 1 < a) :
    Renyi.fullMoment (mass (signedLaw p)) (mass Q) a =
      ∑ x ∈ Finset.univ.image (SamplerLaw.signed (SamplerLaw.level p)),
        mass Q x * (mass (signedLaw p) x / mass Q x)^a := by
  apply tsum_eq_sum; intro x hx
  have outside (i) : x ≠ SamplerLaw.signed (SamplerLaw.level p) i := by
    intro e; exact hx (e ▸ Finset.mem_image_of_mem _ (Finset.mem_univ i))
  have zero : signedLaw p x = 0 := by simp [signedLaw,PMF.map_apply,outside,fun i => (outside i).symm]
  simp [mass,zero,Real.zero_rpow (by linarith : a ≠ 0)]

end
end Frodo.Security.NoiseOWGaussian

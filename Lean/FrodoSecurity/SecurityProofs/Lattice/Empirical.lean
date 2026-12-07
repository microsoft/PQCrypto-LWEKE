import SecurityProofs.Lattice.Grid
import Mathlib.Probability.Moments.Variance
import Mathlib.Probability.Independence.Basic

/-! Finite-sample confidence for all public scale queries. Each coordinate
of the tape is a fresh entire oracle instance, including its own DGS batch.
A variance bound gives an explicit inverse-polynomial error estimate. -/
namespace Frodo.Security.Lattice.BDDEmpirical
open MeasureTheory ProbabilityTheory
open scoped ENNReal
noncomputable section
variable {I Ω : Type*} [Fintype I] [MeasurableSpace Ω]

/-- Marginal law of a single coordinate in a finite product. -/
theorem coordinate (μ : I → Measure Ω) [∀ i, IsProbabilityMeasure (μ i)] (i : I) :
    MeasurePreserving (Function.eval i) (Measure.pi μ) (μ i) :=
  measurePreserving_eval μ i

theorem independent (μ : I → Measure Ω) [∀ i, IsProbabilityMeasure (μ i)] :
    iIndepFun (fun i => (Function.eval i : (I → Ω) → Ω)) (Measure.pi μ) :=
  iIndepFun_pi (μ := μ) (X := fun _ => id) (fun _ => aemeasurable_id)

def bit (A : Set Ω) (x : Ω) : ℝ := A.indicator (fun _ => (1:ℝ)) x

def average (k : ℕ) (i : I) (A : Set Ω) (x : I × Fin k → Ω) : ℝ :=
  (∑ j, bit A (x (i,j)))/(k:ℝ)

def probes (k : ℕ) (μ : I → Measure Ω) : Measure (I × Fin k → Ω) := Measure.pi (fun ij => μ ij.1)

instance (k : ℕ) (μ : I → Measure Ω) [∀ i, IsProbabilityMeasure (μ i)] :
    IsProbabilityMeasure (probes k μ) := by unfold probes; infer_instance

theorem point {k : ℕ} (hk : 0 < k) (μ : I → Measure Ω) [∀ i, IsProbabilityMeasure (μ i)]
    (i : I) (A : Set Ω) (hm : MeasurableSet A) {η : ℝ} (hη : 0 < η) :
    (probes k μ).real {x | η ≤ |average k i A x-(μ i).real A|} ≤ 1/(4*k*η^2) := by
  classical
  let D := probes k μ
  let B : Fin k → (I × Fin k → Ω) → ℝ := fun j x => bit A (x (i,j))
  let S := ∑ j, B j
  have meas : Measurable (bit A) := measurable_const.indicator hm
  have bound (j : Fin k) : ∀ᵐ x ∂D, B j x ∈ Set.Icc 0 1 := Filter.Eventually.of_forall (fun x => by
    dsimp [B,bit]; by_cases h : x (i,j) ∈ A <;> simp [h])
  have M (j : Fin k) : Measurable (B j) := meas.comp (measurable_pi_apply _)
  have lp (j : Fin k) : MemLp (B j) 2 D := memLp_of_bounded (bound j) (M j).aestronglyMeasurable _
  have mean (j : Fin k) : ∫ x, B j x ∂D = (μ i).real A := by
    let c := coordinate (fun ij : I × Fin k => μ ij.1) (i,j)
    have push := integral_map c.measurable.aemeasurable (meas.aestronglyMeasurable :
      AEStronglyMeasurable (bit A) ((Measure.pi (fun ij : I × Fin k => μ ij.1)).map (Function.eval (i,j))))
    rw [c.map_eq] at push
    apply push.symm.trans
    simp [bit,integral_indicator hm,measureReal_def]
  have ES : (∫ x, S x ∂D) = k*(μ i).real A := by
    simp only [S, Finset.sum_apply]
    rw [integral_finsetSum _ (fun j _ => (lp j).integrable (by norm_num))]
    simp [mean]
  have variance : ProbabilityTheory.variance S D ≤ (k:ℝ)/4 := by
    rw [show S = ∑ j, B j from rfl,IndepFun.variance_sum (fun j _ => lp j)]
    · calc
        _ ≤ ∑ _ : Fin k, ((1-0:ℝ)/2)^2 := Finset.sum_le_sum fun j _ =>
          variance_le_sq_of_bounded (bound j) (M j).aemeasurable
        _ = _ := by simp; ring
    · intro j _ l _ h
      apply ((independent (fun ij : I × Fin k => μ ij.1)).indepFun (i:=(i,j)) (j:=(i,l))
        (fun e => h (congrArg Prod.snd e))).comp meas meas
  have kpos : (0:ℝ) < k := by exact_mod_cast hk
  have slp : MemLp S 2 D := memLp_finsetSum' Finset.univ (fun j _ => lp j)
  have prob := meas_ge_le_variance_div_sq slp (mul_pos kpos hη)
  change D {x | (k:ℝ)*η ≤ |S x-(∫ u, S u ∂D)|} ≤ ENNReal.ofReal (ProbabilityTheory.variance S D / ((k:ℝ)*η)^2) at prob
  rw [ES] at prob
  have eq : {x | η ≤ |average k i A x-(μ i).real A|} = {x | (k:ℝ)*η ≤ |S x-k*(μ i).real A|} := by
    ext x
    have ident : (k:ℝ)*(average k i A x-(μ i).real A) = S x - k*(μ i).real A := by
      simp only [average,S,Finset.sum_apply,B]; field_simp
    simp only [Set.mem_setOf_eq,←ident,abs_mul,abs_of_pos kpos,mul_le_mul_iff_of_pos_left kpos]
  rw [eq,measureReal_def]
  apply (ENNReal.toReal_mono ENNReal.ofReal_ne_top prob).trans
  rw [ENNReal.toReal_ofReal (div_nonneg (variance_nonneg ..) (sq_nonneg _))]
  apply (div_le_div_of_nonneg_right variance (sq_nonneg _)).trans_eq
  field_simp

theorem simultaneous {k : ℕ} (hk : 0 < k) (μ : I → Measure Ω) [∀ i, IsProbabilityMeasure (μ i)]
    (A : I → Set Ω) (hm : ∀ i, MeasurableSet (A i)) {η : ℝ} (hη : 0 < η) :
    (probes k μ).real {x | ∃ i, η ≤ |average k i (A i) x-(μ i).real (A i)|} ≤
      (Fintype.card I:ℝ)/(4*k*η^2) := by
  rw [show {x | ∃ i, η ≤ |average k i (A i) x-(μ i).real (A i)|} =
      ⋃ i, {x | η ≤ |average k i (A i) x-(μ i).real (A i)|} by ext; simp]
  apply (measureReal_iUnion_fintype_le _).trans
  calc
    _ ≤ ∑ _ : I, 1/(4*k*η^2) := Finset.sum_le_sum fun i _ => point hk μ i (A i) (hm i) hη
    _ = _ := by simp; ring

end
end Frodo.Security.Lattice.BDDEmpirical

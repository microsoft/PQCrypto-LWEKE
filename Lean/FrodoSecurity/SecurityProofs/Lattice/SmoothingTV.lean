import SecurityProofs.Lattice.Kernel
import Mathlib.MeasureTheory.Integral.Pi
import Mathlib.MeasureTheory.Measure.WithDensity

/-! Passing from a translated coset-mass estimate to statistical distance.
A row consists of a public residue and an arbitrary measurable output (in
particular, a real Gaussian response). The reference law may be nonatomic. -/
namespace Frodo.Security.Lattice.BDDSmoothingTV
open MeasureTheory Set
open scoped BigOperators ENNReal
noncomputable section
variable {X : Type*} [MeasurableSpace X]

/-- Independently sample m rows whose one-row likelihood with respect
to the reference law is w divided by its true normalization. -/
def tiltedRows (μ : Measure X) (w : X → ℝ) (m : ℕ) : Measure (Fin m → X) :=
  (Measure.pi (fun _ : Fin m => μ)).withDensity fun x =>
    ENNReal.ofReal (∏ i, w (x i) / (∫ y, w y ∂μ))

theorem pow_loss (m : ℕ) {c : ℝ} (hc : 0 ≤ c) (h1 : c ≤ 1) :
    1-c^m ≤ m*(1-c) := by
  induction m with
  | zero => simp
  | succ m ih =>
    rw [pow_succ,Nat.cast_succ]
    nlinarith only [ih,mul_nonneg (sub_nonneg.mpr (pow_le_one₀ (n:=m) hc h1)) (sub_nonneg.mpr h1)]

/-- A single common component of probability c gives distance at most 1-c
for every measurable acceptance event. -/
private theorem event_gap (μ : Measure X) [IsProbabilityMeasure μ] (d : X → ℝ) {c : ℝ}
    (c1 : c ≤ 1) (di : Integrable d μ) (mass : ∫ x, d x ∂μ = 1)
    (lower : ∀ x, c ≤ d x) (E : Set X) (hm : MeasurableSet E) :
    |(∫ x in E, d x ∂μ) - μ.real E| ≤ 1-c := by
  have inf (S : Set X) : μ.real S*c ≤ ∫ x in S, d x ∂μ := by
    simpa only [setIntegral_const,smul_eq_mul] using
      (integral_mono (integrable_const c) (di.integrableOn (s := S)) lower)
  have lo := inf E
  have hi := inf Eᶜ
  have split := integral_add_compl hm di
  rw [mass] at split
  rw [measureReal_compl hm] at hi
  simp at hi
  rw [abs_le]
  constructor
  · nlinarith only [lo,mul_nonneg (sub_nonneg.mpr (measureReal_le_one (μ:=μ) (s:=E))) (sub_nonneg.mpr c1)]
  · nlinarith only [hi,split,mul_nonneg (measureReal_nonneg (μ:=μ) (s:=E)) (sub_nonneg.mpr c1)]

/-- If every translated mass is within relative ε of the same positive
constant, compare the normalized real product distributions on every
measurable event. This includes arbitrary postprocessing of all m rows. -/
theorem product_event (μ : Measure X) [IsProbabilityMeasure μ] (w : X → ℝ)
    (wi : Integrable w μ) {K ε : ℝ} (hK : 0 < K) (he : 0 ≤ ε) (he1 : ε < 1)
    (bands : ∀ x, K*(1-ε) ≤ w x ∧ w x ≤ K*(1+ε)) (m : ℕ) (E : Set (Fin m → X))
    (hm : MeasurableSet E) :
    |(tiltedRows μ w m).real E - (Measure.pi (fun _ : Fin m => μ)).real E| ≤
      m * (2*ε/(1+ε)) := by
  let Z := ∫ y, w y ∂μ
  let c := (1-ε)/(1+ε)
  let d := fun x => w x/Z
  let P := Measure.pi fun _ : Fin m => μ
  let D := fun x : Fin m → X => ∏ i, d (x i)
  have pos : 0 < 1+ε := by linarith
  have c0 : 0 ≤ c := div_nonneg (sub_pos.mpr he1).le pos.le
  have c1 : c ≤ 1 := (div_le_one pos).mpr (by linarith)
  have zlo : K*(1-ε) ≤ Z := by
    simpa [Z] using integral_mono (integrable_const (K*(1-ε))) wi (fun x => (bands x).1)
  have zhi : Z ≤ K*(1+ε) := by
    simpa [Z] using integral_mono wi (integrable_const (K*(1+ε))) (fun x => (bands x).2)
  have zpos : 0 < Z := lt_of_lt_of_le (mul_pos hK (sub_pos.mpr he1)) zlo
  have dc (x : X) : c ≤ d x := by
    apply (le_div_iff₀ zpos).mpr
    calc
      c*Z ≤ c*(K*(1+ε)) := mul_le_mul_of_nonneg_left zhi c0
      _ = K*(1-ε) := by dsimp [c]; field_simp [pos.ne']
      _ ≤ w x := (bands x).1
  have di : Integrable d μ := wi.div_const Z
  have dz : ∫ x, d x ∂μ = 1 := by
    dsimp only [d]
    rw [integral_div,show (∫ x, w x ∂μ) = Z from rfl,div_self zpos.ne']
  letI : MeasureSpace X := ⟨μ⟩
  haveI : IsProbabilityMeasure (volume : Measure X) := inferInstanceAs (IsProbabilityMeasure μ)
  have Di : Integrable D P := Integrable.fintype_prod (fun _ : Fin m => di)
  have Dz : ∫ x, D x ∂P = 1 := by
    calc
      _ = (∫ x, d x ∂μ)^m := by simpa using integral_fintype_prod_eq_pow (ι := Fin m) d
      _ = _ := by rw [dz,one_pow]
  have Dc (x : Fin m → X) : c^m ≤ D x := by
    have hle : ∀ s : Finset (Fin m), (∏ _i ∈ s, c) ≤ ∏ i ∈ s, d (x i) := by
      intro s; classical
      induction s using Finset.induction_on with
      | empty => simp
      | insert a s ha ih =>
        rw [Finset.prod_insert ha, Finset.prod_insert ha]
        exact mul_le_mul (dc (x a)) ih (Finset.prod_nonneg fun _ _ => c0) (c0.trans (dc (x a)))
    simpa [D] using hle Finset.univ
  have cn := pow_nonneg c0 m
  have actual : (tiltedRows μ w m).real E = ∫ x in E, D x ∂P := by
    rw [measureReal_def,tiltedRows,withDensity_apply _ hm]
    exact (integral_eq_lintegral_of_nonneg_ae (Filter.Eventually.of_forall (fun x => le_trans cn (Dc x)))
      Di.integrableOn.aestronglyMeasurable).symm
  rw [actual]
  apply (event_gap P D (pow_le_one₀ c0 c1) Di Dz Dc E hm).trans
  calc
    _ ≤ (m:ℝ)*(1-c) := pow_loss m c0 c1
    _ = _ := by
      congr 1
      dsimp only [c]
      field_simp [pos.ne']
      ring

end
end Frodo.Security.Lattice.BDDSmoothingTV

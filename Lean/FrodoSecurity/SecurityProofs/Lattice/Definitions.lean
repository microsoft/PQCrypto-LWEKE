import Mathlib.Algebra.Order.Round
import Mathlib.Data.ZMod.Basic
import Mathlib.MeasureTheory.Constructions.Pi
import Mathlib.MeasureTheory.Function.Floor
import Mathlib.MeasureTheory.Measure.Lebesgue.Basic
import ToMathlib.General
import Mathlib.Probability.Distributions.Gaussian.Real
import Mathlib.Tactic.Linarith
import Mathlib.Tactic.FieldSimp
import Mathlib.Tactic.Ring

/-! Rounding the continuous torus samples in PRS17 Definitions 2.2–2.3 to
Frodo Definition 14, and the metric promise in Definition 25.
Theorems below are independent of lattice hardness. -/
namespace Frodo.Security.Lattice
open Set MeasureTheory
open scoped BigOperators ENNReal
noncomputable section

/-- The representative of x ∈ ℝ/ℤ is multiplied by q before rounding. -/
def discretize (q : ℕ) (x : ℝ) : ZMod q := round ((q : ℝ) * x)

theorem discretize_periodic (q : ℕ) (x : ℝ) (k : ℤ) :
    discretize q (x + k) = discretize q x := by
  unfold discretize
  have h : (q : ℝ) * (x + k) = q * x + ((q : ℤ) * k : ℤ) := by push_cast; ring
  rw [h, round_add_intCast]
  push_cast
  simp

/-- Rounding commutes with the integer secret-dependent shift for every error
value, including the half-integer ties. For e drawn from D_α the integer error
has the rounded law of q e. -/
theorem discretize_signal (q : ℕ) [NeZero q] (z : ℤ) (e : ℝ) :
    discretize q ((z : ℝ) / q + e) = (z : ZMod q) + (round ((q : ℝ) * e) : ZMod q) := by
  have hq : (q : ℝ) ≠ 0 := by exact_mod_cast NeZero.ne q
  have h : (q : ℝ) * (z / q + e) = q * e + (z : ℝ) := by field_simp; ring
  rw [discretize, h, round_add_intCast, Int.cast_add, add_comm]

/-- The representatives in this length-one interval have exactly q rounding cells. -/
def edge (q k : ℕ) : ℝ := ((k : ℝ) - 1/2) / q
def domain (q : ℕ) := Ico (edge q 0) (edge q q)
def cell (q k : ℕ) := Ico (edge q k) (edge q (k+1))

private theorem in_cell {q k : ℕ} [NeZero q] {x : ℝ} :
    x ∈ cell q k ↔ round ((q:ℝ)*x) = (k:ℤ) := by
  have hq : (0 : ℝ) < q := by exact_mod_cast Nat.pos_of_ne_zero (NeZero.ne q)
  rw [round_eq, Int.floor_eq_iff]
  change (_ / (q:ℝ) ≤ x ∧ x < _ / q) ↔ _
  rw [div_le_iff₀ hq, lt_div_iff₀ hq]
  push_cast
  constructor <;> intro h <;> constructor <;> linarith [h.1,h.2,mul_comm x (q:ℝ)]

theorem fiber (q : ℕ) [NeZero q] (y : ZMod q) :
    discretize q ⁻¹' {y} ∩ domain q = cell q y.val := by
  have hq : (0 : ℝ) < q := by exact_mod_cast Nat.pos_of_ne_zero (NeZero.ne q)
  ext x
  change (discretize q x = y ∧ _ / (q:ℝ) ≤ x ∧ x < _ / q) ↔ _
  rw [div_le_iff₀ hq, lt_div_iff₀ hq, in_cell]
  constructor
  · rintro ⟨hy,hlo,hhi⟩
    have h0 : 0 ≤ round ((q:ℝ)*x) := by
      rw [round_eq, Int.floor_nonneg]; push_cast at hlo; linarith [mul_comm x (q:ℝ)]
    have h1 : round ((q:ℝ)*x) < (q:ℤ) := by
      rw [round_eq, Int.floor_lt]; push_cast; linarith [mul_comm x (q:ℝ)]
    rw [← hy, discretize, ZMod.val_intCast, Int.emod_eq_of_lt h0 h1]
  · intro hr
    constructor
    · simp [discretize, hr]
    · rw [round_eq, Int.floor_eq_iff] at hr
      have hv : (y.val : ℝ) + 1 ≤ q := by exact_mod_cast (ZMod.val_lt y)
      push_cast at *
      constructor <;> linarith [hr.1,hr.2,mul_comm x (q:ℝ), Nat.cast_nonneg (α:=ℝ) y.val]

theorem discretize_measurable (q : ℕ) : Measurable (discretize q) := by
  have hr : Measurable (fun x : ℝ => round ((q:ℝ)*x)) := by
    simp only [round_eq]
    exact Int.measurable_floor.comp ((measurable_const.mul measurable_id).add measurable_const)
  exact (Measurable.of_discrete (f := fun z : ℤ => (z : ZMod q))).comp hr

def torusUniform (q : ℕ) : Measure ℝ := volume.restrict (domain q)
def residueUniform (q : ℕ) [NeZero q] : Measure (ZMod q) :=
  (PMF.uniformOfFintype (ZMod q)).toMeasure

/-- A Haar-uniform torus representative rounds to an exactly uniform residue. -/
theorem discretize_uniform (q : ℕ) [NeZero q] :
    MeasurePreserving (discretize q) (torusUniform q) (residueUniform q) := by
  refine ⟨discretize_measurable q, Measure.ext_of_singleton fun y => ?_⟩
  have hy := (discretize_measurable q) (measurableSet_singleton y)
  rw [Measure.map_apply (discretize_measurable q) (measurableSet_singleton y),
    torusUniform, Measure.restrict_apply hy, fiber, cell, Real.volume_Ico, residueUniform,
    PMF.toMeasure_apply_singleton _ _ (measurableSet_singleton _), PMF.uniformOfFintype_apply]
  have hed : edge q (y.val+1) - edge q y.val = (q:ℝ)⁻¹ := by
    unfold edge
    push_cast
    ring
  have hq : (0:ℝ) < q := by exact_mod_cast Nat.pos_of_ne_zero (NeZero.ne q)
  rw [hed, ENNReal.ofReal_inv_of_pos hq, ZMod.card]
  simp

/-- The exact null distribution is preserved for every number of independent samples. -/
theorem discretize_uniform_samples (q m : ℕ) [NeZero q] :
    MeasurePreserving (fun x : Fin m → ℝ => fun i => discretize q (x i))
      (Measure.pi fun _ : Fin m => torusUniform q)
      (Measure.pi fun _ : Fin m => residueUniform q) := by
  letI : IsProbabilityMeasure (residueUniform q) := inferInstanceAs (IsProbabilityMeasure (PMF.uniformOfFintype (ZMod q)).toMeasure)
  exact measurePreserving_pi _ _ (fun _ => discretize_uniform q)

abbrev Rows (q n m : ℕ) := Fin m → Fin n → ZMod q
abbrev Tapes (q n m : ℕ) := Rows q n m × (Fin n → ZMod q) × (Fin m → ℝ)
abbrev Input (q n m : ℕ) (B : Type) := Rows q n m × (Fin m → B)

def dot {q n : ℕ} (a s : Fin n → ZMod q) : ZMod q := ∑ j, a j * s j

/-- The same secret s is used for all rows. A real response is a representative
of its class modulo one, and any integer translates are allowed by periodicity. -/
def torusSignal (q n m : ℕ) (t : Tapes q n m) : Input q n m ℝ :=
  (t.1, fun i => ((dot (t.1 i) t.2.1).val : ℝ) / q + t.2.2 i)

def roundedSignal (q n m : ℕ) (t : Tapes q n m) : Input q n m (ZMod q) :=
  (t.1, fun i => dot (t.1 i) t.2.1 + (round ((q : ℝ) * t.2.2 i) : ZMod q))

def roundInput (q n m : ℕ) (x : Input q n m ℝ) : Input q n m (ZMod q) :=
  (x.1, fun i => discretize q (x.2 i))

theorem roundInput_signal (q n m : ℕ) [NeZero q] (t : Tapes q n m) :
    roundInput q n m (torusSignal q n m t) = roundedSignal q n m t := by
  unfold roundInput torusSignal roundedSignal
  congr 1
  funext i
  simpa [roundInput,torusSignal,roundedSignal] using
    discretize_signal q ((dot (t.1 i) t.2.1).val : ℤ) (t.2.2 i)

instance torusUniform_isProbability (q : ℕ) [NeZero q] :
    IsProbabilityMeasure (torusUniform q) := by
  have hq : (q:ℝ) ≠ 0 := by exact_mod_cast NeZero.ne q
  constructor
  rw [torusUniform,Measure.restrict_apply MeasurableSet.univ, Set.univ_inter,
    domain,Real.volume_Ico,edge,edge]
  convert ENNReal.ofReal_one using 2
  push_cast
  field_simp
  ring

/-- The supplied acceptance set can depend jointly on every public coefficient
and response. The two signed advantages are exactly equal. The signal tape may
have any probability law, so in particular it may sample one uniform secret,
independent uniform rows, and independent continuous Gaussian errors. The null
world independently draws m uniform torus responses or m uniform residues.
The public rows have the same law in both null worlds. -/
theorem discretize_advantage (q n m : ℕ) [NeZero q]
    (realLaw : Measure (Tapes q n m)) (rowsLaw : Measure (Rows q n m)) [IsFiniteMeasure rowsLaw]
    (accept : Set (Input q n m (ZMod q))) :
    (realLaw ((fun x => roundInput q n m (torusSignal q n m x)) ⁻¹' accept)).toReal -
      ((rowsLaw.prod (Measure.pi fun _ : Fin m => torusUniform q))
        (roundInput q n m ⁻¹' accept)).toReal =
    (realLaw (roundedSignal q n m ⁻¹' accept)).toReal -
      ((rowsLaw.prod (Measure.pi fun _ : Fin m => residueUniform q)) accept).toReal := by
  have hor := (MeasurePreserving.id rowsLaw).prod (discretize_uniform_samples q m)
  have hmap : MeasurePreserving (roundInput q n m)
    (rowsLaw.prod (Measure.pi fun _ : Fin m => torusUniform q))
    (rowsLaw.prod (Measure.pi fun _ : Fin m => residueUniform q)) := hor
  have hA : MeasurableSet accept := accept.toFinite.measurableSet
  simp only [roundInput_signal, hmap.measure_preimage hA.nullMeasurableSet]

/-- Frodo's Dₛ uses standard deviation s/√(2π). For positive s its
density is exp(−πx²/s²)/s. -/
def gaussian (s : ℝ) : Measure ℝ :=
  ProbabilityTheory.gaussianReal 0 ⟨s^2 / (2*Real.pi), by positivity⟩

def roundedGaussian (s : ℝ) : Measure ℤ := (gaussian s).map round

private theorem measurable_round_real : Measurable (round : ℝ → ℤ) := by
  change Measurable (fun x : ℝ => round x)
  simp only [round_eq]
  exact Int.measurable_floor.comp (measurable_id.add measurable_const)

instance gaussian_isProbability (s : ℝ) : IsProbabilityMeasure (gaussian s) := by
  unfold gaussian
  exact ProbabilityTheory.instIsProbabilityMeasureGaussianReal _ _

instance roundedGaussian_isProbability (s : ℝ) : IsProbabilityMeasure (roundedGaussian s) :=
  ⟨by
    unfold roundedGaussian
    rw [Measure.map_apply measurable_round_real MeasurableSet.univ, Set.preimage_univ, measure_univ]⟩

theorem scale_and_round (q : ℕ) (α : ℝ) :
    MeasurePreserving (fun e : ℝ => round ((q : ℝ) * e))
      (gaussian α) (roundedGaussian (α*q)) := by
  have hm : Measurable (fun e : ℝ => (q : ℝ)*e) := measurable_const.mul measurable_id
  refine ⟨measurable_round_real.comp hm, ?_⟩
  change Measure.map (round ∘ ((q : ℝ) * ·)) (gaussian α) = _
  unfold roundedGaussian gaussian
  have hmul := ProbabilityTheory.gaussianReal_map_const_mul (μ := (0 : ℝ))
    (v := ⟨α^2/(2*Real.pi), by positivity⟩) (q : ℝ)
  rw [← Measure.map_map measurable_round_real hm]
  change Measure.map round ((ProbabilityTheory.gaussianReal 0 ⟨α^2/(2*Real.pi), _⟩).map ((q : ℝ) * ·)) = _
  rw [hmul]
  congr 2
  · simp
  · ext
    change (q : ℝ)^2 * (α^2 / (2*Real.pi)) = (α*q)^2/(2*Real.pi)
    ring

def uniformLaw (T : Type) [Fintype T] [Nonempty T] [MeasurableSpace T] : Measure T :=
  (PMF.uniformOfFintype T).toMeasure

instance uniformLaw_isProbability (T : Type) [Fintype T] [Nonempty T] [MeasurableSpace T] :
    IsProbabilityMeasure (uniformLaw T) := by unfold uniformLaw; infer_instance

abbrev IntegerTapes (q n m : ℕ) := Rows q n m × (Fin n → ZMod q) × (Fin m → ℤ)

def integerSignal (q n m : ℕ) (t : IntegerTapes q n m) : Input q n m (ZMod q) :=
  (t.1, fun i => dot (t.1 i) t.2.1 + (t.2.2 i : ZMod q))

def realTapesLaw (q n m : ℕ) [NeZero q] (α : ℝ) : Measure (Tapes q n m) :=
  (uniformLaw (Rows q n m)).prod ((uniformLaw (Fin n → ZMod q)).prod
    (Measure.pi fun _ : Fin m => gaussian α))

def integerTapesLaw (q n m : ℕ) [NeZero q] (s : ℝ) : Measure (IntegerTapes q n m) :=
  (uniformLaw (Rows q n m)).prod ((uniformLaw (Fin n → ZMod q)).prod
    (Measure.pi fun _ : Fin m => roundedGaussian s))

/-- Exact signed decision advantage: a continuous-torus DLWE challenger of
width α can feed a Frodo DLWE distinguisher at rounded-Gaussian width αq.
Public rows and the secret are uniform and independent; noise is iid and the
secret is shared across all m samples. Taking absolute values recovers PRS's
advantage convention. -/
theorem gaussian_dlwe_advantage (q n m : ℕ) [NeZero q] (α : ℝ)
    (accept : Set (Input q n m (ZMod q))) :
    (realTapesLaw q n m α ((fun t => roundInput q n m (torusSignal q n m t)) ⁻¹' accept)).toReal -
      (((uniformLaw (Rows q n m)).prod (Measure.pi fun _ : Fin m => torusUniform q))
        (roundInput q n m ⁻¹' accept)).toReal =
    (integerTapesLaw q n m (α*q) (integerSignal q n m ⁻¹' accept)).toReal -
      (((uniformLaw (Rows q n m)).prod (Measure.pi fun _ : Fin m => residueUniform q)) accept).toReal := by
  rw [discretize_advantage]
  let rnd := fun x : Tapes q n m =>
    (x.1, x.2.1, fun i => round ((q:ℝ)*x.2.2 i))
  have hp : MeasurePreserving rnd (realTapesLaw q n m α) (integerTapesLaw q n m (α*q)) :=
    (MeasurePreserving.id _).prod ((MeasurePreserving.id _).prod
      (measurePreserving_pi _ _ (fun _ => scale_and_round q α)))
  have hm : MeasurableSet (integerSignal q n m ⁻¹' accept) :=
    Set.Countable.measurableSet (Set.to_countable _)
  exact congrArg (fun v : ℝ≥0∞ => v.toReal - _) (hp.measure_preimage hm.nullMeasurableSet)

/-- Uniqueness part of the BDD promise. The separation hypothesis follows from
the minimum nonzero vector length for the lattice under consideration. -/
theorem bdd_unique {E : Type*} [PseudoMetricSpace E] (L : Set E) (t : E)
    (lambda₁ d : ℝ) (sep : ∀ a ∈ L, ∀ b ∈ L, a ≠ b → lambda₁ ≤ dist a b)
    (radius : d < lambda₁ / 2) {a b : E} (ha : a ∈ L) (hb : b ∈ L)
    (hda : dist a t ≤ d) (hdb : dist b t ≤ d) : a = b := by
  by_contra h
  have := dist_triangle a t b
  rw [dist_comm t b] at this
  linarith [sep a ha b hb h]

/-- The general constant in Frodo Remark 4 allocates squared radius
(1 − 1/C²)(αq/r)² to the BDD error. -/
theorem effective_radius_sq (C a : ℝ) (hC : 1 ≤ C) :
    (Real.sqrt (1 - 1/C^2) * a)^2 + (a/C)^2 = a^2 := by
  have hc : 0 < C := lt_of_lt_of_le zero_lt_one hC
  have hsq : 1 ≤ C^2 := by nlinarith [sq_nonneg (C-1)]
  have hpos : 0 ≤ 1 - 1/C^2 := sub_nonneg.mpr ((div_le_one (by positivity)).mpr hsq)
  rw [mul_pow, Real.sq_sqrt hpos]
  field_simp
  ring


end
end Frodo.Security.Lattice

import SecurityProofs.Lattice.FiniteDecoder.Rational
import SecurityProofs.Lattice.FiniteDecoder.Clipped

/-! The rational decoder and its refinement for every independent draw and
every adaptive branch. The remaining primitives are the supplied DGS oracle,
finite independent samples, and the supplied decision subroutine. -/
namespace Frodo.Security.Lattice.BDDApprox
open MeasureTheory BDDBasisMetric BDDGridBudget BDDDescent BDDLocalization BDDWalk BDDFullRadius BDDFiniteGaussian
open private width_pos integerProb from SecurityProofs.Lattice.FiniteDecoder.Finite
open private BDDFullRadius.measurable_decode from SecurityProofs.Lattice.FullRadius

def wordBit (q G B : ℕ) (M : Bases n) (y : RationalPoint n) (s : ℚ)
    (test : Input q n m (ZMod q) → Bool) (t : IntTapes q n m) : Bool :=
  if safeRows B t then test (renderQ q G M y s t) else false

noncomputable section
abbrev ROracle (n K : ℕ) := RationalPoint n → Fin (count K+1) → PMF Bool

def oracleQ (q m K B : ℕ) [NeZero q] (T : NoiseTable) (M : Bases n) (D : E n ≃L[ℝ] E n)
    {r : ℚ} (hr : 0<r) (s : ℚ) (test : Input q n m (ZMod q) → Bool) : ROracle n K := fun y i =>
  let P := coins T.bins T.piSteps T.order T.radius T.coinBits T.extraBits
  let R := multiplier K i*r
  have pos : 0<(R:ℝ) := by exact_mod_cast mul_pos (zero_lt_one.trans_le (multiplier_ge K i)) hr
  let Q := integerLaw q m D pos P
  haveI : IsProbabilityMeasure Q := by dsimp only [Q]; infer_instance
  Q.toPMF.map (wordBit q (discretization T) B M y s test)

theorem oracleQ_correct (q m K B : ℕ) [NeZero q] (T : NoiseTable) (M : Bases n) {D : E n ≃L[ℝ] E n}
    (ok : Represents M D) {r : ℚ} (hr : 0<r) (s : ℚ) (test : Input q n m (ZMod q) → Bool)
    (y : RationalPoint n) (i : Fin (count K+1)) :
    oracleQ q m K B T M D hr s test y i =
      wordOracle q m K B T D (by exact_mod_cast hr : 0<(r:ℝ)) (s:ℝ) {u | test u=true} (point y) i := by
  classical
  unfold oracleQ wordOracle
  dsimp only
  simp only [Rat.cast_mul]
  congr 1
  funext u
  simp only [wordBit,renderQ_correct q _ M ok,Set.mem_setOf_eq]
  have bit (b : Bool) [Decidable (b=true)] : decide (b=true)=b := by cases b <;> simp
  simp only [bit]

def compareQ (O : ROracle n K) (y : Bool → RationalPoint n) : PMF Bool :=
  let P := BDDEmpirical.probes (samples K) fun i : BDDDirection.Queries (count K) => (O (y i.1) i.2).toMeasure
  let law := P.map (decisionBit K)
  haveI : IsProbabilityMeasure P := by dsimp only [P]; infer_instance
  haveI : IsProbabilityMeasure law := isProbabilityMeasure_map Measurable.of_discrete.aemeasurable
  law.toPMF

theorem compareQ_correct (kp : 0<K) (P : ROracle n K) (O : Oracle n K)
    (sim : ∀ y i,P y i=O (point y) i) (y : Bool → RationalPoint n) :
    compareQ P y = compare O (point ∘ y) := by
  unfold compareQ compare tape
  simp only [sim,Function.comp_apply,funext (decision_correct K kp)]

abbrev RTest (n : ℕ) := (Bool → RationalPoint n) → PMF Bool

def warmQ (F : RTest n) (d : ℚ) (y : RationalPoint n) :=
  collect (fun i : Axis n => F (pairQ y d i)) (moveQ y d)
def halveQ (F : RTest n) (R : ℚ) (y : RationalPoint n) :=
  collect (fun i : Index n => F (probesQ y R i)) (refineQ y R)

def pathsQ (F : RTest n) (d : ℚ) (L : ℕ) (start : RationalPoint n) : PMF (RationalPoint n) :=
  (walk (fun _ => warmQ F d) start (gain n^2)).bind
    fun y => walk (fun j => halveQ F (radiusQ (d/6) j)) y L

private theorem walk_sim {X Y : Type*} (p : X → Y) (F : ℕ → X → PMF X) (G : ℕ → Y → PMF Y)
    (step : ∀ i x,(F i x).map p=G i (p x)) (x : X) (L : ℕ) :
    (walk F x L).map p = walk G (p x) L := by
  induction L with
  | zero => exact PMF.pure_map _ _
  | succ j ih =>
    simp only [walk,PMF.map_bind,step,←ih,PMF.bind_map,Function.comp_def]

theorem pathsQ_correct (F : RTest n) (G : Test n) (sim : ∀ y,F y=G (point ∘ y))
    (d : ℚ) (L : ℕ) (x : RationalPoint n) :
    (pathsQ F d L x).map point = paths G (d:ℝ) L (point x) := by
  have w (y : RationalPoint n) : (warmQ F d y).map point=warm G (d:ℝ) (point y) := by
    unfold warmQ warm collect; rw [PMF.map_comp]
    simp only [sim,Function.comp_def,pairQ_correct,moveQ_correct]
  have h (R : ℚ) (y : RationalPoint n) : (halveQ F R y).map point=refineCenter G (R:ℝ) (point y) := by
    unfold halveQ refineCenter collect; rw [PMF.map_comp]
    simp only [sim,Function.comp_def,probesQ_correct,refineQ_correct]
  have u (y : RationalPoint n) : (walk (fun j => halveQ F (radiusQ (d/6) j)) y L).map point =
      walk (fun j => refineCenter G (radiusAt ((d:ℝ)/6) j)) (point y) L := by
    apply walk_sim;intro j a;simpa [radiusAt,radiusQ] using h (radiusQ (d/6) j) a
  unfold pathsQ paths
  rw [PMF.map_bind,←walk_sim point _ _ (fun _ => w) x (gain n^2),PMF.bind_map]
  simp only [Function.comp_def,u]

def centersQ (O : ROracle n K) (d : ℚ) (L : ℕ) (x : RationalPoint n) : Measure (Seeds n → RationalPoint n) :=
  Measure.pi (fun i : Seeds n => (pathsQ (compareQ O) d L (seedQ x d i)).toMeasure)

theorem rational_failure (kp : 0<K) (M : Bases n) {D : E n ≃L[ℝ] E n} (ok : Represents M D)
    (P : ROracle n K) (O : Oracle n K) (sim : ∀ y i,P y i=O (point y) i)
    (x : RationalPoint n) {d : ℚ} (hd : 0≤d) (L : ℕ) (z : IVec n) :
    (centersQ P d L x).real {ys | answerQ M x d ys ≠ z} =
    (centers O (d:ℝ) L (point x)).real {ys | answer D (point x) (d:ℝ) ys ≠ z} := by
  let μ := fun i : Seeds n => (pathsQ (compareQ P) d L (seedQ x d i)).toMeasure
  let ν := fun i : Seeds n => (paths (compare O) (d:ℝ) L (seedPoint (point x) d i)).toMeasure
  have mp (i : Seeds n) : MeasurePreserving point (μ i) (ν i) := by
    refine ⟨Measurable.of_discrete,?_⟩
    dsimp only [μ,ν]; rw [PMF.toMeasure_map _ _ Measurable.of_discrete,pathsQ_correct _ _ (compareQ_correct kp P O sim),seedQ_correct]
  let V := fun ys : Seeds n → E n => answer D (point x) (d:ℝ) ys
  have mv : Measurable V :=
    (Measurable.of_discrete (f:=firstValid D (point x) (d:ℝ))).comp
      (measurable_pi_lambda fun i => (BDDFullRadius.measurable_decode D).comp (measurable_pi_apply i))
  have bad : MeasurableSet {ys | V ys ≠ z} := (mv (measurableSet_singleton z)).compl
  have eq := (measurePreserving_pi μ ν mp).measure_preimage bad.nullMeasurableSet
  apply congrArg ENNReal.toReal
  change Measure.pi μ _ = Measure.pi ν _
  convert eq using 2
  ext y;simp [V,Function.comp_def,answerQ_correct M ok x hd]

end
end Frodo.Security.Lattice.BDDApprox

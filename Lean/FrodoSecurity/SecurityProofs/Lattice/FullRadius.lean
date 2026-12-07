import SecurityProofs.Lattice.Boundary

/-! Public decoding on the full Frodo/PRS BDD radius. The initial list
contains the target itself and one short shift in each signed coordinate.
Every branch runs the same fixed algorithms. The first decoded public
lattice candidate within the original promise radius is returned. -/
namespace Frodo.Security.Lattice.BDDFullRadius
open BDDBasisMetric BDDCovariance BDDDescent BDDWalk MeasureTheory
open scoped ENNReal
noncomputable section

abbrev Seeds (n : ℕ) := Option (Axis n)
def warmScale (q n m : ℕ) (r d : ℝ) := precision q n m 1 r (d/32)
def finalScale (q m : ℕ) (D : E n ≃L[ℝ] E n) (r d : ℝ) :=
  precision q n m (rounds D (d/6)) r (d/6)

def branch (q m K : ℕ) [NeZero q] (D : E n ≃L[ℝ] E n) {r : ℝ} (hr : 0<r) (s d ε : ℝ)
    (A : Set (Input q n m (ZMod q))) (start : E n) : PMF (E n) :=
  (walk (fun _ => BDDBoundary.update q m K D hr s d (warmScale q n m r d) ε A) start (gain n^2)).bind
    fun y => algorithm q m K D hr s (finalScale q m D r d) ε A (d/6) y (rounds D (d/6))

def outputs (q m K : ℕ) [NeZero q] (D : E n ≃L[ℝ] E n) {r : ℝ} (hr : 0<r) (s d ε : ℝ)
    (A : Set (Input q n m (ZMod q))) (target : E n) : Measure (Seeds n → E n) :=
  Measure.pi (fun i : Seeds n => (branch q m K D hr s d ε A (seedPoint target d i)).toMeasure)

def firstValid {I : Type*} [Fintype I] [Encodable I] (D : E n ≃L[ℝ] E n) (target : E n) (d : ℝ) (choices : I → IVec n) : IVec n :=
  let ix := (ordered I).find? (fun i => decide (‖target-freq D (choices i)‖ ≤ d))
  (ix.map choices).getD 0

private theorem firstValid_eq {I : Type*} [Fintype I] [Encodable I] (D : E n ≃L[ℝ] E n) (z : IVec n) (target : E n)
    {d : ℝ} (cap : ‖target-freq D z‖ ≤ d) (unique : ∀ w, ‖target-freq D w‖ ≤ d → w=z)
    (choices : I → IVec n) (i : I) (good : choices i=z) : firstValid D target d choices = z := by
  unfold firstValid
  cases h : (ordered I).find? (fun k => decide (‖target-freq D (choices k)‖ ≤ d)) with
  | none => exact False.elim ((List.find?_eq_none.mp h) i (by simp) (by simp [good,cap]))
  | some j =>
    have tag := List.find?_some h
    exact unique (choices j) (of_decide_eq_true tag)

def answer (D : E n ≃L[ℝ] E n) (target : E n) (d : ℝ) (centers : Seeds n → E n) : IVec n :=
  firstValid D target d (fun i => decode D (centers i))

private theorem measurable_decode (D : E n ≃L[ℝ] E n) : Measurable (decode D) := by
  apply measurable_pi_lambda; intro i
  have f : Measurable (fun x : E n => D.toContinuousLinearMap.adjoint x i) :=
    (measurable_pi_apply i).comp ((coords n).continuous.measurable.comp D.toContinuousLinearMap.adjoint.continuous.measurable)
  simp only [decode,round_eq]
  exact Int.measurable_floor.comp (f.add measurable_const)

/-- Number of distance comparisons per branch, before multiplication by
2(K^32+1)K^84 oracle calls per comparison. -/
def comparisons (D : E n ≃L[ℝ] E n) (d : ℝ) : ℕ :=
  (gain n)^2*(2*n)+(rounds D (d/6))*(n*(8*n+1))

theorem branch_failure (q n m K : ℕ) [NeZero q] (A : Set (Input q n m (ZMod q)))
    {C α r ξ ε d : ℝ} (hc : 1<C) (ha : 0<α) (hr : 0<r) (hξ : 0≤ξ)
    (wr : C*(q:ℝ)*ξ ≤ r) (he : 0≤ε) (he1 : ε<1) (D : E n ≃L[ℝ] E n)
    (smooth : SmoothingAt (lattice D) ξ ε) (z : IVec n) (target : E n) (hd : 0<d)
    (near : ‖target-freq D z‖ ≤ d-2*h n d) (outer : d ≤ BDDOHCP.radius C α q r)
    (hK : 64 ≤ K) (hm : m ≤ K) (ec : ε ≤ 1/(K:ℝ)^26)
    (kw : warmScale q n m r d ≤ K) (kf : finalScale q m D r d ≤ K)
    (hn : 0<n) (budget : gain n ^ 2 ≤ K) (axis : 36*n ≤ K)
    (adv : 1/(K:ℝ) ≤ |BDDDecision.acceptance q n m α A-BDDResponse.null q n m A|) :
    (branch q m K D hr (α/C) d ε A target).toMeasure.real {y | decode D y ≠ z} ≤
      (comparisons D d : ℝ)/(K:ℝ)^4 := by
  let κ := warmScale q n m r d
  let w := walk (fun _ => BDDBoundary.update q m K D hr (α/C) d κ ε A) target (gain n^2)
  let good := fun y => algorithm q m K D hr (α/C) (finalScale q m D r d) ε A (d/6) y (rounds D (d/6))
  let s := {y : E n | d/6 < ‖y-freq D z‖}
  let t := {y : E n | decode D y ≠ z}
  let loss : ℝ := (rounds D (d/6):ℝ)*((n*(8*n+1):ℕ)*(1/(K:ℝ)^4))
  have pos : 0 ≤ loss := by dsimp [loss]; positivity
  have ms : MeasurableSet s := measurableSet_lt measurable_const (measurable_id.sub measurable_const).norm
  have mt : MeasurableSet t := ((measurable_decode D) (measurableSet_singleton z)).compl
  have ks := precision_bounds q n m 1 hr (by positivity : 0<d/32)
  have floor : Real.exp (-(κ/2)) ≤ (r/(q:ℝ))^2*(d/16)^2 := by
    have eq : 2 * radiusAt (d/32) (1-1) = d/16 := by
      simp only [Nat.sub_self, radiusAt, pow_zero, div_one]; ring
    have hmin := ks.2.2.2
    rw [eq] at hmin
    exact hmin
  have pre := BDDBoundary.descent q n m K A hc ha hr hξ wr he he1 D smooth z target hd near outer floor
    ks.1 ks.2.1 ks.2.2.1 hK hm kw ec hn budget adv
  have hh := BDDWalk.transport w good ms mt (δ:=ENNReal.ofReal loss) (by
    intro x hx
    have risk := public_decoder q n m K A hc ha hr hξ wr he he1 D smooth z x (by positivity : 0<d/6)
      (le_of_not_gt hx) (by linarith only [outer]) hK hm kf ec hn axis adv
    exact (ENNReal.le_ofReal_iff_toReal_le (measure_ne_top _ _) pos).mpr risk)
  have cert := ENNReal.toReal_mono (by finiteness) hh
  rw [ENNReal.toReal_add (measure_ne_top _ _) ENNReal.ofReal_ne_top,ENNReal.toReal_ofReal pos] at cert
  apply cert.trans
  change w.toMeasure.real s + loss ≤ _
  exact (add_le_add_left pre loss).trans_eq (by unfold loss comparisons; push_cast; ring)

/-- The maximum BDD radius is permitted. The standard strict
half-separation promise guarantees that the first passing lattice candidate
has the right coordinate. Only one initial branch must give a good output. -/
theorem full_radius (q n m K : ℕ) [NeZero q] (A : Set (Input q n m (ZMod q)))
    {C α r ξ ε d sepLength : ℝ} (hc : 1<C) (ha : 0<α) (hr : 0<r) (hξ : 0≤ξ)
    (wr : C*(q:ℝ)*ξ ≤ r) (he : 0≤ε) (he1 : ε<1) (D : E n ≃L[ℝ] E n)
    (smooth : SmoothingAt (lattice D) ξ ε) (z : IVec n) (target : E n) (hd : 0<d)
    (cap : ‖target-freq D z‖ ≤ d) (outer : d ≤ BDDOHCP.radius C α q r)
    (separation : ∀ w, w ≠ z → sepLength ≤ dist (freq D z) (freq D w)) (half : d<sepLength/2)
    (hK : 64 ≤ K) (hm : m ≤ K) (ec : ε ≤ 1/(K:ℝ)^26)
    (kw : warmScale q n m r d ≤ K) (kf : finalScale q m D r d ≤ K)
    (hn : 0<n) (budget : gain n ^ 2 ≤ K) (axis : 36*n ≤ K)
    (adv : 1/(K:ℝ) ≤ |BDDDecision.acceptance q n m α A-BDDResponse.null q n m A|) :
    (outputs q m K D hr (α/C) d ε A target).real {centers | answer D target d centers ≠ z} ≤
      (comparisons D d:ℝ)/(K:ℝ)^4 := by
  classical
  let laws := fun i : Seeds n => (branch q m K D hr (α/C) d ε A (seedPoint target d i)).toMeasure
  let B := {y : E n | decode D y ≠ z}
  obtain ⟨i,hi⟩ := BDDDescent.start hn (target-freq D z) hd cap
  have shift : seedPoint (target-freq D z) d i = seedPoint target d i-freq D z := by
    cases i with
    | none => rfl
    | some i => dsimp [seedPoint,shifted]; abel
  rw [shift] at hi
  have risk := branch_failure q n m K A hc ha hr hξ wr he he1 D smooth z (seedPoint target d i) hd hi outer
    hK hm ec kw kf hn budget axis adv
  have c := BDDEmpirical.coordinate laws i
  have obs := Measure.le_map_apply (μ:=Measure.pi laws) c.measurable.aemeasurable B
  rw [c.map_eq] at obs
  apply (measureReal_mono (μ:=Measure.pi laws) (s₂:=(Function.eval i) ⁻¹' B) ?_).trans
    ((ENNReal.toReal_mono (measure_ne_top _ _) obs).trans risk)
  intro y bad
  by_contra! good
  apply bad (firstValid_eq D z target cap (fun w yes => ?_) (fun j => decode D (y j)) i (by simpa [B] using good))
  by_contra no
  have dd := (dist_triangle (freq D z) target (freq D w))
  rw [dist_comm (freq D z) target,dist_eq_norm target (freq D z),dist_eq_norm target (freq D w)] at dd
  linarith only [yes,cap,dd,separation w no,half]

/-- All signed starts, adaptive comparison sites, log-grid points, and
repetitions indexing individual m-row decision samples in one run. -/
abbrev Calls (n K L : ℕ) := Seeds n ×
  ((Fin (gain n^2) × Axis n) ⊕ (Fin L × BDDLocalization.Index n)) ×
  (BDDDirection.Queries (BDDGridBudget.count K) × Fin (BDDGridBudget.repeats K))

theorem call_count (K : ℕ) (D : E n ≃L[ℝ] E n) (d : ℝ) :
    Fintype.card (Calls n K (rounds D (d/6))) =
      (2*n+1)*comparisons D d*(2*(K^32+1)*K^84) := by
  change Fintype.card (Seeds n ×
    ((Fin (gain n^2) × Axis n) ⊕ (Fin (rounds D (d/6)) × BDDLocalization.Index n)) ×
    (BDDDirection.Queries (BDDGridBudget.count K) × Fin (BDDGridBudget.repeats K))) = _
  repeat' rw [Fintype.card_prod]
  simp only [Seeds, Axis, BDDLocalization.Index, BDDDirection.Queries, Fintype.card_prod,
    Fintype.card_sum, Fintype.card_option, Fintype.card_bool, Fintype.card_fin]
  unfold comparisons BDDGridBudget.count BDDGridBudget.repeats
  ring

/-- Repeat the entire decoder on independent inputs and keep the first
candidate satisfying the original BDD distance check. -/
def repeated (D : E n ≃L[ℝ] E n) (target : E n) (d : ℝ) {T : ℕ} (ω : Fin T → Seeds n → E n) : IVec n :=
  firstValid D target d (fun j => answer D target d (ω j))

theorem amplification (D : E n ≃L[ℝ] E n) (target : E n) (z : IVec n) {d δ : ℝ}
    (cap : ‖target-freq D z‖ ≤ d) (unique : ∀ w, ‖target-freq D w‖ ≤ d → w=z)
    (μ : Measure (Seeds n → E n)) [IsProbabilityMeasure μ]
    (single : μ.real {x | answer D target d x ≠ z} ≤ δ) (T : ℕ) :
    (Measure.pi (fun _ : Fin T => μ)).real {ω | repeated D target d ω ≠ z} ≤ δ^T := by
  let B := {x : Seeds n → E n | answer D target d x ≠ z}
  have incl : {ω : Fin T → Seeds n → E n | repeated D target d ω ≠ z} ⊆ Set.univ.pi (fun _ => B) := by
    intro ω fail j _ eq
    exact fail (firstValid_eq D z target cap unique _ j eq)
  apply (measureReal_mono incl).trans
  rw [measureReal_def,Measure.pi_pi,Finset.prod_const,Finset.card_univ,Fintype.card_fin,ENNReal.toReal_pow]
  exact pow_le_pow_left₀ measureReal_nonneg single T

end
end Frodo.Security.Lattice.BDDFullRadius

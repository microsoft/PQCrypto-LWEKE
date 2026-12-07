import SecurityProofs.Lattice.FiniteDecoder.Walk

/-! The worst-case decoder with approximate decision bits throughout both
adaptive walks. The public search length is an integer precision bound. -/
namespace Frodo.Security.Lattice.BDDApprox
open MeasureTheory BDDBasisMetric BDDCovariance BDDDescent BDDWalk BDDGridBudget
open BDDFullRadius (Seeds answer)
open private BDDFullRadius.firstValid_eq BDDFullRadius.measurable_decode from SecurityProofs.Lattice.FullRadius
open scoped ENNReal
noncomputable section

def paths (F : Test n) (d : ℝ) (L : ℕ) (start : E n) : PMF (E n) :=
  (walk (fun _ => warm F d) start (gain n^2)).bind
    fun y => walk (fun j => refineCenter F (radiusAt (d/6) j)) y L

def centers (O : Oracle n K) (d : ℝ) (L : ℕ) (target : E n) : Measure (Seeds n → E n) :=
  Measure.pi (fun i : Seeds n => (paths (compare O) d L (seedPoint target d i)).toMeasure)

def sites (n L : ℕ) := (gain n)^2*(2*n)+L*(n*(8*n+1))

theorem full_radius (q n m K L : ℕ) [NeZero q] (A : Set (Input q n m (ZMod q)))
    {C α r ξ ε d sepLength : ℝ} (hc : 1<C) (ha : 0<α) (hr : 0<r) (hξ : 0≤ξ)
    (wr : C*(q:ℝ)*ξ ≤ r) (he : 0≤ε) (he1 : ε<1) (D : E n ≃L[ℝ] E n)
    (smooth : SmoothingAt (lattice D) ξ ε) (z : IVec n) (target : E n) (hd : 0<d)
    (cap : ‖target-freq D z‖ ≤ d) (outer : d ≤ BDDOHCP.radius C α q r)
    (separation : ∀ w, w ≠ z → sepLength ≤ dist (freq D z) (freq D w)) (half : d<sepLength/2)
    (hK : 64 ≤ K) (hm : 2*m ≤ K) (ec : ε ≤ 1/(K:ℝ)^26)
    (warmFloor : Real.exp (-((K:ℝ)/2)) ≤ (r/q)^2*(d/16)^2)
    (finalFloor : Real.exp (-((K:ℝ)/2)) ≤ (r/q)^2*(2*radiusAt (d/6) (L-1))^2)
    (fine : ‖D.toContinuousLinearMap.adjoint‖*radiusAt (d/6) L < 1/2)
    (hn : 0<n) (budget : gain n ^ 2 ≤ K) (axis : 36*n ≤ K)
    (adv : 1/(K:ℝ) ≤ |BDDDecision.acceptance q n m α A-BDDResponse.null q n m A|)
    (O : Oracle n K) (ok : Accurate q m K D hr (α/C) (BDDOHCP.radius C α q r) A z O) :
    (centers O d L target).real {ys | answer D target d ys ≠ z} ≤ (sites n L:ℝ)/(K:ℝ)^4 := by
  classical
  have cert : Reliable (compare O) (freq D z) q K r d := by
    intro x domain nz bound
    exact direction q n m K A hc ha hr hξ wr he he1 D smooth z x (fun t => (domain t).trans outer)
      nz bound (by exact_mod_cast (show 1≤K by omega)) (by exact_mod_cast (show 2*n≤K by omega))
      (by exact_mod_cast hm) hK (by omega) le_rfl ec adv O ok
  obtain ⟨i,hi⟩ := BDDDescent.start hn (target-freq D z) hd cap
  have shift : seedPoint (target-freq D z) d i = seedPoint target d i-freq D z := by
    cases i with
    | none => rfl
    | some j => dsimp [seedPoint,shifted]; abel
  rw [shift] at hi
  let F := compare O
  let w := walk (fun _ => warm F d) (seedPoint target d i) (gain n^2)
  let after := fun y => walk (fun j => refineCenter F (radiusAt (d/6) j)) y L
  let s := {y : E n | d/6<‖y-freq D z‖}
  let t := {y : E n | decode D y ≠ z}
  let loss : ℝ := (L:ℝ)*((n*(8*n+1):ℕ)*(1/(K:ℝ)^4))
  have pos : 0≤loss := by dsimp [loss]; positivity
  have ms : MeasurableSet s := measurableSet_lt measurable_const (measurable_id.sub measurable_const).norm
  have mt : MeasurableSet t := ((BDDFullRadius.measurable_decode D) (measurableSet_singleton z)).compl
  have pre := warm_walk F (freq D z) q K hn hd budget cert warmFloor (seedPoint target d i) hi
  have h := transport w after ms mt (δ:=ENNReal.ofReal loss) (by
    intro y hy
    have c : Reliable F (freq D z) q K r (6*(d/6)) := by convert cert using 1; ring
    have res := halving F (freq D z) q K L hn (by positivity : 0<d/6) axis c finalFloor y (le_of_not_gt hy)
    exact (ENNReal.le_ofReal_iff_toReal_le (measure_ne_top _ _) pos).mpr (decoded D z _ fine res))
  have h' := ENNReal.toReal_mono (by finiteness) h
  rw [ENNReal.toReal_add (measure_ne_top _ _) ENNReal.ofReal_ne_top,ENNReal.toReal_ofReal pos] at h'
  have one : (paths F d L (seedPoint target d i)).toMeasure.real t ≤ (sites n L:ℝ)/(K:ℝ)^4 := by
    apply h'.trans
    change w.toMeasure.real s+loss ≤ _
    exact (add_le_add_left pre loss).trans_eq (by unfold loss sites; push_cast; ring)
  let laws := fun j : Seeds n => (paths F d L (seedPoint target d j)).toMeasure
  have marginal := BDDEmpirical.coordinate laws i
  have obs := Measure.le_map_apply (μ:=Measure.pi laws) marginal.measurable.aemeasurable t
  rw [marginal.map_eq] at obs
  apply (measureReal_mono (μ:=Measure.pi laws) (s₂:=(Function.eval i) ⁻¹' t) ?_).trans
    ((ENNReal.toReal_mono (measure_ne_top _ _) obs).trans one)
  intro y bad
  by_contra! good
  apply bad (BDDFullRadius.firstValid_eq D z target cap (fun w yes => ?_) (fun j => decode D (y j)) i (by simpa [t] using good))
  by_contra no
  have dd := dist_triangle (freq D z) target (freq D w)
  rw [dist_comm (freq D z) target,dist_eq_norm target (freq D z),dist_eq_norm target (freq D w)] at dd
  linarith only [yes,cap,dd,separation w no,half]

abbrev Calls (n K L : ℕ) := Seeds n ×
  ((Fin (gain n^2) × Axis n) ⊕ (Fin L × BDDLocalization.Index n)) ×
  (BDDDirection.Queries (count K) × Fin (samples K))
theorem call_count (n K L : ℕ) :
    Fintype.card (Calls n K L) = (2*n+1)*sites n L*(8*(K^32+1)*K^84) := by
  change Fintype.card (Seeds n × ((Fin (gain n^2) × Axis n) ⊕
    (Fin L × BDDLocalization.Index n)) × (BDDDirection.Queries (count K) × Fin (samples K))) = _
  repeat' rw [Fintype.card_prod]
  simp only [Seeds, Axis, BDDLocalization.Index, BDDDirection.Queries, Fintype.card_prod,
    Fintype.card_sum, Fintype.card_option, Fintype.card_bool, Fintype.card_fin]
  unfold sites samples count repeats
  ring

end
end Frodo.Security.Lattice.BDDApprox

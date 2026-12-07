import SecurityProofs.Lattice.Descent

/-! Fresh public comparison tapes for the finite descent near the boundary
of the BDD promise. Only the one good public initialization needs to succeed. -/
namespace Frodo.Security.Lattice.BDDBoundary
open BDDBasisMetric BDDCovariance BDDGridBudget BDDDirection BDDDescent MeasureTheory
open scoped ENNReal
noncomputable section

abbrev Tapes (q n m K : ℕ) := Axis n → Tape q n m (count K) (repeats K)

def tapeLaw (q m K : ℕ) [NeZero q] (D : E n ≃L[ℝ] E n) {r : ℝ} (hr : 0<r) (s : ℝ) : Measure (Tapes q n m K) :=
  Measure.pi (fun _ : Axis n => law q m (count K) (repeats K) D hr s (step K))

private instance test_probability (q m K : ℕ) [NeZero q] (D : E n ≃L[ℝ] E n) {r : ℝ} (hr : 0<r) (s : ℝ) :
    IsProbabilityMeasure (law q m (count K) (repeats K) D hr s (step K)) := by
  unfold law BDDEmpirical.probes
  haveI (i : Queries (count K) × Fin (repeats K)) : IsProbabilityMeasure
      (BDDPublicDecision.sampleLaw q m D (mul_pos (Real.exp_pos (BDDGrid.times (count K) (step K) i.1.2)) hr) s) := by
    dsimp [BDDPublicDecision.sampleLaw]; infer_instance
  infer_instance

private instance prob (q m K : ℕ) [NeZero q] (D : E n ≃L[ℝ] E n) {r : ℝ} (hr : 0<r) (s : ℝ) :
    IsProbabilityMeasure (tapeLaw q m K D hr s) := by unfold tapeLaw; infer_instance

def threshold (m K : ℕ) (κ ε : ℝ) :=
  BDDGrid.mesh (count K) (step K) m+2*error (BDDGrid.horizon (count K) (step K)) m κ (tolerance K) ε

def reads (q m K : ℕ) (D : E n ≃L[ℝ] E n) (target : E n) (d κ ε : ℝ)
    (A : Set (Input q n m (ZMod q))) (ω : Tapes q n m K) (i : Axis n) : Bool :=
  closer q (count K) (repeats K) D (pair target d i) A (step K) (threshold m K κ ε) (ω i)

private theorem reads_meas (q m K : ℕ) [NeZero q] (D : E n ≃L[ℝ] E n) (target : E n) (d κ ε : ℝ)
    (A : Set (Input q n m (ZMod q))) : Measurable (reads q m K D target d κ ε A) := by
  apply measurable_pi_lambda; intro i; apply measurable_to_bool
  let S := scores q (count K) (repeats K) D (pair target d i) A (step K)
  have ms (b) : Measurable (fun ω : Tapes q n m K => S (ω i) b) :=
    (BDDWalk.score_meas q _ _ D _ A _ b).comp (measurable_pi_apply i)
  simpa only [reads,closer,Set.preimage,Set.mem_singleton_iff,decide_eq_true_eq,Pi.sub_apply] using
    measurableSet_lt (f:=fun _ => threshold m K κ ε) measurable_const ((ms true).sub (ms false))

def update (q m K : ℕ) [NeZero q] (D : E n ≃L[ℝ] E n) {r : ℝ} (hr : 0<r) (s d κ ε : ℝ)
    (A : Set (Input q n m (ZMod q))) (target : E n) : PMF (E n) :=
  let ms := (tapeLaw q m K D hr s).map (reads q m K D target d κ ε A)
  haveI : IsProbabilityMeasure ms := isProbabilityMeasure_map (reads_meas q m K D target d κ ε A).aemeasurable
  ms.toPMF.map (move target d)

private theorem update_law (q m K : ℕ) [NeZero q] (D : E n ≃L[ℝ] E n) {r : ℝ} (hr : 0<r) (s d κ ε : ℝ)
    (A : Set (Input q n m (ZMod q))) (target : E n) {B : Set (E n)} (mb : MeasurableSet B) :
    (update q m K D hr s d κ ε A target).toMeasure B = (tapeLaw q m K D hr s)
      {ω | move target d (reads q m K D target d κ ε A ω) ∈ B} := by
  have mf : Measurable (move target d) := Measurable.of_discrete
  unfold update
  rw [PMF.toMeasure_map_apply _ _ _ mf mb,Measure.toPMF_toMeasure,Measure.map_apply (reads_meas ..) (mf mb)]
  rfl

def energy (n : ℕ) (d : ℝ) (j : ℕ) := max ((d/6)^2) ((d-2*h n d)^2-j*(h n d)^2)

private theorem invariant {n : ℕ} (hn : 0<n) {d : ℝ} (hd : 0<d) (j : ℕ) :
    energy n d j ≤ (d-2*h n d)^2 := by
  have lim := limits hn hd
  exact max_le (pow_le_pow_left₀ (by positivity) (by linarith only [lim.1,lim.2.1] : d/6 ≤ d-2*h n d) 2)
    (sub_le_self _ (mul_nonneg (Nat.cast_nonneg _) (sq_nonneg _)))

private theorem evolve {n K : ℕ} (hn : 0<n) (hd : 0<d) (j : ℕ) (x : E n)
    (current : ‖x‖^2 ≤ energy n d j) (budget : gain n ^ 2 ≤ K) (a : Axis n → Bool)
    (answers : d/8 ≤ ‖x‖ → ∀ i, ¬((‖pair x d i false‖ ≤ ‖pair x d i true‖ ∧ a i = true) ∨
      (1/(K:ℝ) ≤ Real.log (‖pair x d i false‖/‖pair x d i true‖) ∧ a i = false))) :
    ‖move x d a‖^2 ≤ energy n d (j+1) := by
  have lim := limits hn hd
  have dpos : 0 ≤ d-2*h n d := by linarith only [lim.1,lim.2.1]
  have near : ‖x‖ ≤ d-2*h n d := by nlinarith only [current.trans (invariant hn hd j),norm_nonneg x,dpos]
  by_cases ge : d/8 ≤ ‖x‖
  · have step := progress hn x hd near ge budget a (answers ge)
    unfold energy at current ⊢
    by_cases within : ‖x‖^2 ≤ (d/6)^2
    · apply le_trans _ (le_max_left ..); linarith only [within,step,sq_nonneg (h n d)]
    · have top := (le_max_iff.mp current).resolve_left within
      apply le_trans _ (le_max_right ..)
      push_cast; linarith only [top,step]
  · apply le_trans _ (le_max_left ..)
    exact pow_le_pow_left₀ (norm_nonneg _) ((move_dist x d lim.1.le a).trans
      (by linarith only [lim.2.1,lim.1,lt_of_not_ge ge])) 2

private theorem move_sub (x c : E n) (d : ℝ) (a : Axis n → Bool) :
    move x d a-c = move (x-c) d a := by
  unfold move
  split
  · rfl
  · dsimp [shifted]; abel

private theorem last {n : ℕ} (hn : 0<n) {d : ℝ} (hd : 0<d) :
    energy n d (gain n ^ 2) = (d/6)^2 := by
  have gp : 0<(gain n:ℝ) := by dsimp [gain]; positivity
  have eq : ((gain n ^ 2 : ℕ):ℝ)*(h n d)^2 = d^2 := by unfold h; push_cast; field_simp
  have lim := limits hn hd
  unfold energy; rw [eq,max_eq_left]
  have le : (d-2*h n d)^2 ≤ d^2 := pow_le_pow_left₀ (by linarith only [lim.1,lim.2.1])
    (by linarith only [lim.1]) 2
  linarith only [le,sq_nonneg (d/6)]

/-- All descent updates use fresh m-sample LWE comparisons. For a start
with two step lengths of slack, at most (128n²)² updates place the public
point within d/6 of the hidden center. -/
theorem descent (q n m K : ℕ) [NeZero q] (A : Set (Input q n m (ZMod q)))
    {C α r ξ ε κ d : ℝ} (hc : 1<C) (ha : 0<α) (hr : 0<r) (hξ : 0≤ξ)
    (wr : C*(q:ℝ)*ξ ≤ r) (he : 0≤ε) (he1 : ε<1) (D : E n ≃L[ℝ] E n)
    (smooth : SmoothingAt (lattice D) ξ ε) (z : IVec n) (target : E n) (hd : 0<d)
    (near : ‖target-freq D z‖ ≤ d-2*h n d) (outer : d ≤ BDDOHCP.radius C α q r)
    (floor : Real.exp (-(κ/2)) ≤ (r/(q:ℝ))^2*(d/16)^2)
    (k1 : 1 ≤ κ) (kn : 2*(n:ℝ) ≤ κ) (km : 2*(m:ℝ) ≤ κ)
    (hK : 64 ≤ K) (hm : m ≤ K) (kc : κ ≤ K) (ec : ε ≤ 1/(K:ℝ)^26)
    (hn : 0<n) (budget : gain n ^ 2 ≤ K)
    (adv : 1/(K:ℝ) ≤ |BDDDecision.acceptance q n m α A-BDDResponse.null q n m A|) :
    (BDDWalk.walk (fun _ => update q m K D hr (α/C) d κ ε A) target (gain n^2)).toMeasure.real
      {y | d/6 < ‖y-freq D z‖} ≤ (gain n^2:ℕ)*((2*n:ℕ)*(1/(K:ℝ)^4)) := by
  classical
  let bad := fun j => {y : E n | energy n d j < ‖y-freq D z‖^2}
  have M (j) : MeasurableSet (bad j) := measurableSet_lt measurable_const
    ((measurable_id.sub measurable_const).norm.pow_const _)
  let δ : ℝ := (2*n:ℕ)*(1/(K:ℝ)^4)
  have δ0 : 0 ≤ δ := by dsimp [δ]; positivity
  have init : target ∉ bad 0 := by
    change ¬energy n d 0 < ‖target-freq D z‖^2
    apply not_lt_of_ge
    exact (pow_le_pow_left₀ (norm_nonneg _) near 2).trans (by simp only [energy,Nat.cast_zero,zero_mul,sub_zero]; exact le_max_right ..)
  have result := BDDWalk.accumulated (fun _ => update q m K D hr (α/C) d κ ε A) target bad M init
    (L:=gain n^2) (δ:=ENNReal.ofReal δ) (by
      intro j _ y ok
      let x := y-freq D z
      let μ := law q m (count K) (repeats K) D hr (α/C) (step K)
      let go := fun i => closer q (count K) (repeats K) D (pair y d i) A (step K) (threshold m K κ ε)
      let event := fun i => {ω | d/8 ≤ ‖x‖ ∧ ((‖pair x d i false‖ ≤ ‖pair x d i true‖ ∧ go i ω = true) ∨
        (1/(K:ℝ) ≤ Real.log (‖pair x d i false‖/‖pair x d i true‖) ∧ go i ω = false))}
      have current : ‖x‖^2 ≤ energy n d j := le_of_not_gt ok
      have risk (i : Axis n) : μ.real (event i) ≤ 1/(K:ℝ)^4 := by
        by_cases far : d/8 ≤ ‖x‖
        · have lim := limits hn hd
          have nearX : ‖x‖ ≤ d-2*h n d := by nlinarith only [current.trans (invariant hn hd j),norm_nonneg x,lim.1,lim.2.1]
          have b := pair_range x hd hn nearX far i
          have law := polynomial_direction q n m K A hc ha hr hξ wr he he1 D smooth z (pair x d i)
            (fun t => (b t).2.trans outer) (fun t => by linarith only [(b t).1,hd])
            (fun t => floor.trans (mul_le_mul_of_nonneg_left (pow_le_pow_left₀ (by positivity) (b t).1 2) (sq_nonneg _)))
            k1 kn km hK hm kc ec adv
          have eq : (fun t => freq D z+pair x d i t) = pair y d i := by
            funext t; cases t <;> dsimp [pair,shifted,x] <;> abel
          dsimp only at law; rw [eq] at law
          simpa only [event,far,true_and,go,threshold,μ] using law
        · simp [event,far]
      have union := BDDLocalization.union_coordinates μ event risk
      rw [update_law _ _ _ _ _ _ _ _ _ _ _ (M _)]
      apply (ENNReal.le_ofReal_iff_toReal_le (measure_ne_top _ _) δ0).mpr
      apply (measureReal_mono (μ:=tapeLaw q m K D hr (α/C)) (s₂:={ω | ∃ i, ω i ∈ event i}) ?_).trans
        (union.trans_eq (by simp [Axis,Fintype.card_prod,δ,Nat.mul_comm]))
      intro ω ex; by_contra! good
      have pr := evolve hn hd j x current budget (reads q m K D y d κ ε A ω)
        (fun far i no => good ⟨i,far,no⟩)
      change energy n d (j+1) < ‖move y d _-freq D z‖^2 at ex
      rw [move_sub] at ex; exact (not_lt_of_ge pr) ex)
  have le := ENNReal.toReal_mono (by finiteness) result
  have eq : bad (gain n^2) = {y | d/6 < ‖y-freq D z‖} := by
    ext y
    change energy n d (gain n^2) < ‖y - freq D z‖ ^ 2 ↔ d / 6 < ‖y - freq D z‖
    rw [last hn hd]
    constructor <;> intro hn' <;> nlinarith [sq_nonneg (d / 6 - ‖y - freq D z‖), norm_nonneg (y - freq D z), hd]
  rw [eq] at le
  simpa only [measureReal_def,ENNReal.toReal_mul,ENNReal.toReal_natCast,ENNReal.toReal_ofReal δ0] using le

end
end Frodo.Security.Lattice.BDDBoundary

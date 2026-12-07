import SecurityProofs.Lattice.FiniteDecoder.Direction

/-! Running the full BDD search against approximate, independently sampled
decision replies. Only one branch must stay within the decoding promise. -/
namespace Frodo.Security.Lattice.BDDApprox
open MeasureTheory BDDBasisMetric BDDCovariance BDDDescent BDDLocalization BDDWalk
open scoped ENNReal
open private BDDBoundary.evolve BDDBoundary.invariant BDDBoundary.move_sub BDDBoundary.last
  from SecurityProofs.Lattice.Boundary
open private BDDWalk.radius_anti BDDWalk.radius_succ from SecurityProofs.Lattice.Walk
noncomputable section

abbrev Test (n : ℕ) := (Bool → E n) → PMF Bool

def Reliable (F : Test n) (z : E n) (q K : ℕ) (r d : ℝ) : Prop :=
  ∀ x : Bool → E n, (∀ t, ‖x t‖ ≤ d) → (∀ t, 0<‖x t‖) →
    (∀ t, Real.exp (-((K:ℝ)/2)) ≤ (r/q)^2*‖x t‖^2) →
    (F (fun t => z+x t)).toMeasure.real (wrong K x) ≤ 1/(K:ℝ)^4

def collect {I X : Type*} [Fintype I] (tests : I → PMF Bool) (move : (I → Bool) → X) : PMF X :=
  (Measure.pi (fun i => (tests i).toMeasure)).toPMF.map move

private theorem bad_collect {I X : Type*} [Fintype I] [MeasurableSpace X]
    (tests : I → PMF Bool) (move : (I → Bool) → X) (B : Set X) (mb : MeasurableSet B)
    (bad : I → Set Bool) {e : ℝ} (each : ∀ i,(tests i).toMeasure.real (bad i) ≤ e)
    (badAt : ∀ a, move a ∈ B → ∃ i, a i ∈ bad i) :
    (collect tests move).toMeasure.real B ≤ Fintype.card I * e := by
  classical
  let laws := fun i => (tests i).toMeasure
  let sb := fun i : I => (Function.eval i : (I → Bool) → Bool) ⁻¹' bad i
  unfold collect Measure.real
  rw [PMF.toMeasure_map_apply _ _ _ Measurable.of_discrete mb,Measure.toPMF_toMeasure]
  change (Measure.pi laws).real (move ⁻¹' B) ≤ _
  apply (measureReal_mono (s₂:=⋃ i, sb i) (fun x hx => Set.mem_iUnion.mpr (badAt x hx))).trans
  apply (measureReal_iUnion_fintype_le _).trans
  calc
    _ ≤ ∑ _ : I,e := Finset.sum_le_sum fun i _ => by
      have c := BDDEmpirical.coordinate laws i
      exact (congrArg ENNReal.toReal (c.measure_preimage (bad i).toFinite.measurableSet.nullMeasurableSet)).le.trans (each i)
    _ = _ := by simp

def warm (F : Test n) (d : ℝ) (y : E n) :=
  collect (fun i : Axis n => F (pair y d i)) (move y d)

def refineCenter (F : Test n) (R : ℝ) (y : E n) :=
  collect (fun i : Index n => F (probes y R i)) (fun a => y-estimate n R a)

theorem warm_walk (F : Test n) (z : E n) (q K : ℕ) {r d : ℝ}
    (hn : 0<n) (hd : 0<d) (budget : gain n ^ 2 ≤ K) (cert : Reliable F z q K r d)
    (floor : Real.exp (-((K:ℝ)/2)) ≤ (r/q)^2*(d/16)^2)
    (start : E n) (near : ‖start-z‖ ≤ d-2*h n d) :
    (walk (fun _ => warm F d) start (gain n ^ 2)).toMeasure.real {y | d/6<‖y-z‖} ≤
      (gain n^2:ℕ)*((2*n:ℕ)*(1/(K:ℝ)^4)) := by
  let bad := fun j => {y : E n | BDDBoundary.energy n d j < ‖y-z‖^2}
  have M (j) : MeasurableSet (bad j) := measurableSet_lt measurable_const ((measurable_id.sub measurable_const).norm.pow_const _)
  let δ : ℝ := (2*n:ℕ)*(1/(K:ℝ)^4)
  have δ0 : 0≤δ := by dsimp [δ]; positivity
  have init : start ∉ bad 0 := by
    change ¬ BDDBoundary.energy n d 0 < ‖start-z‖^2
    apply not_lt_of_ge ((pow_le_pow_left₀ (norm_nonneg _) near 2).trans ?_)
    simp only [BDDBoundary.energy,Nat.cast_zero,zero_mul,sub_zero]; exact le_max_right ..
  have result := accumulated (fun _ => warm F d) start bad M init (L:=gain n^2) (δ:=ENNReal.ofReal δ) (by
    intro j _ y valid
    let x := y-z
    let B := fun i : Axis n => {v : Bool | d/8 ≤ ‖x‖ ∧ v ∈ wrong K (pair x d i)}
    have cur : ‖x‖^2 ≤ BDDBoundary.energy n d j := le_of_not_gt valid
    have one (i : Axis n) : (F (pair y d i)).toMeasure.real (B i) ≤ 1/(K:ℝ)^4 := by
      by_cases far : d/8 ≤ ‖x‖
      · have lim := limits hn hd
        have nearX : ‖x‖ ≤ d-2*h n d := by nlinarith only [cur.trans (BDDBoundary.invariant hn hd j),norm_nonneg x,lim.2.1,lim.1]
        have b := pair_range x hd hn nearX far i
        have res := cert (pair x d i) (fun t => (b t).2) (fun t => by linarith only [(b t).1,hd])
          (fun t => floor.trans (mul_le_mul_of_nonneg_left (pow_le_pow_left₀ (by positivity) (b t).1 2) (sq_nonneg _)))
        have eq : (fun t => z+pair x d i t) = pair y d i := by funext t; cases t <;> dsimp [pair,shifted,x] <;> abel
        simpa only [B,far,true_and,Set.setOf_mem_eq,eq] using res
      · simp [B,far]
    apply (ENNReal.le_ofReal_iff_toReal_le (measure_ne_top _ _) δ0).mpr
    apply (bad_collect _ _ (bad (j+1)) (M _) B one ?_).trans_eq
    · simp [Axis,Fintype.card_prod,δ,Nat.mul_comm]
    · intro a fails; by_contra clean
      have pr := BDDBoundary.evolve hn hd j x cur budget a (fun far i bad => clean ⟨i,far,bad⟩)
      change BDDBoundary.energy n d (j+1) < ‖move y d a-z‖^2 at fails
      rw [BDDBoundary.move_sub] at fails; exact (not_lt_of_ge pr) fails)
  have le := ENNReal.toReal_mono (by finiteness) result
  have eq : bad (gain n^2) = {y : E n | d/6 < ‖y-z‖} := by
    ext y
    change BDDBoundary.energy n d (gain n^2) < ‖y-z‖^2 ↔ d/6 < ‖y-z‖
    rw [BDDBoundary.last hn hd]
    constructor <;> intro hn' <;> nlinarith only [hn',norm_nonneg (y-z),hd]
  rw [eq] at le
  simpa only [measureReal_def,ENNReal.toReal_mul,ENNReal.toReal_natCast,ENNReal.toReal_ofReal δ0] using le

theorem halving (F : Test n) (z : E n) (q K L : ℕ) {r R : ℝ} (hn : 0<n) (hr : 0<R)
    (axis : 36*n ≤ K) (cert : Reliable F z q K r (6*R))
    (floor : Real.exp (-((K:ℝ)/2)) ≤ (r/q)^2*(2*radiusAt R (L-1))^2)
    (start : E n) (near : ‖start-z‖ ≤ R) :
    (walk (fun j => refineCenter F (radiusAt R j)) start L).toMeasure.real {y | radiusAt R L<‖y-z‖} ≤
      (L:ℝ)*((n*(8*n+1):ℕ)*(1/(K:ℝ)^4)) := by
  let bad := fun j => {y : E n | radiusAt R j < ‖y-z‖}
  have M (j) : MeasurableSet (bad j) := measurableSet_lt measurable_const (measurable_id.sub measurable_const).norm
  let δ : ℝ := (n*(8*n+1):ℕ)*(1/(K:ℝ)^4)
  have δ0 : 0≤δ := by dsimp [δ]; positivity
  have result := accumulated (fun j => refineCenter F (radiusAt R j)) start bad M
    (by simpa [bad,radiusAt] using not_lt_of_ge near) (δ:=ENNReal.ofReal δ) (L:=L) (by
      intro j hj y valid
      let x := y-z
      let U := radiusAt R j
      have up : U ≤ R := by simpa [U,radiusAt] using BDDWalk.radius_anti hr.le (Nat.zero_le j)
      have pos : 0<U := by dsimp [U,radiusAt]; positivity
      have cur : ‖x‖ ≤ U := le_of_not_gt valid
      let B := fun ij : Index n => wrong K (probes x U ij)
      have one (ij) : (F (probes y U ij)).toMeasure.real (B ij) ≤ 1/(K:ℝ)^4 := by
        have b := probe_range hn x pos cur ij
        have low := BDDWalk.radius_anti hr.le (show j ≤ L-1 by omega)
        have res := cert (probes x U ij) (fun t => (b t).2.trans (by linarith only [up] : 6*U ≤ 6*R))
          (fun t => by linarith only [(b t).1,pos]) (fun t => floor.trans (mul_le_mul_of_nonneg_left
            (pow_le_pow_left₀ (by dsimp [radiusAt]; positivity) ((mul_le_mul_of_nonneg_left low (by norm_num : (0:ℝ)≤2)).trans (b t).1) 2) (sq_nonneg _)))
        have eq : (fun t => z+probes x U ij t) = probes y U ij := by funext t; dsimp [probes,x]; abel
        simpa only [eq] using res
      apply (ENNReal.le_ofReal_iff_toReal_le (measure_ne_top _ _) δ0).mpr
      apply (bad_collect _ _ (bad (j+1)) (M _) B one ?_).trans_eq
      · simp [Index,Fintype.card_prod,δ]
      · intro a fails; by_contra clean
        have pr := contract hn axis x pos cur a (fun i ex => clean ⟨i,ex⟩)
        change radiusAt R (j+1) < ‖y-estimate n U a-z‖ at fails
        rw [BDDWalk.radius_succ,show y-estimate n U a-z=x-estimate n U a by dsimp [x]; abel] at fails
        exact (not_lt_of_ge pr) fails)
  have le := ENNReal.toReal_mono (by finiteness) result
  simpa only [measureReal_def,bad,ENNReal.toReal_mul,ENNReal.toReal_natCast,ENNReal.toReal_ofReal δ0] using le

end
end Frodo.Security.Lattice.BDDApprox

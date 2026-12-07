import SecurityProofs.Lattice.Localization

/-! Fresh-tape multiscale localization. Each step samples a finite
transcript from the full public oracle experiment before the next step
reuses its improved target. -/
namespace Frodo.Security.Lattice.BDDWalk
open BDDBasisMetric BDDCovariance BDDGridBudget BDDDirection BDDLocalization MeasureTheory
open scoped ENNReal
noncomputable section

theorem score_meas (q N k : ℕ) [NeZero q] (D : E n ≃L[ℝ] E n) (targets : Bool → E n)
    (A : Set (Input q n m (ZMod q))) (h : ℝ) (b : Bool) :
    Measurable (fun ω => scores q N k D targets A h ω b) := by
  let a := fun (i : Fin (N+1)) (ω : Tape q n m N k) =>
    BDDEmpirical.average k (b,i) (observedSet q D (targets b) A) ω
  have obs (i) : Measurable (a i) := by
    have bit : Measurable (BDDEmpirical.bit (observedSet q D (targets b) A)) :=
      measurable_const.indicator (measurable_set ..)
    exact (Finset.measurable_sum _ fun j _ => bit.comp (measurable_pi_apply ((b,i),j))).div_const _
  let f := fun (i : Fin (N+1)) (ω : Tape q n m N k) =>
    (1+BDDGrid.times N h i)*|a i ω-a (Fin.last N) ω|
  have mf (i) : Measurable (f i) := measurable_const.mul (continuous_abs.measurable.comp ((obs i).sub (obs _)))
  have sup := Finset.measurable_sup' (s:=Finset.univ) Finset.univ_nonempty (fun i _ => mf i)
  convert sup using 1
  funext ω; exact (Finset.sup'_apply Finset.univ_nonempty f ω).symm

def replies (q m K : ℕ) (D : E n ≃L[ℝ] E n) (target : E n) (R κ ε : ℝ)
    (A : Set (Input q n m (ZMod q))) (ω : StageTape q n m K) (ij : Index n) : Bool :=
  closer q (count K) (repeats K) D (probes target R ij) A (step K)
    (BDDGrid.mesh (count K) (step K) m+2*error (BDDGrid.horizon (count K) (step K)) m κ (tolerance K) ε) (ω ij)

private theorem replies_meas (q m K : ℕ) [NeZero q] (D : E n ≃L[ℝ] E n) (target : E n) (R κ ε : ℝ)
    (A : Set (Input q n m (ZMod q))) : Measurable (replies q m K D target R κ ε A) := by
  apply measurable_pi_lambda
  intro i
  apply measurable_to_bool
  let τ := BDDGrid.mesh (count K) (step K) m+2*error (BDDGrid.horizon (count K) (step K)) m κ (tolerance K) ε
  let S := scores q (count K) (repeats K) D (probes target R i) A (step K)
  have MS (b) : Measurable (fun ω : StageTape q n m K => S (ω i) b) := (score_meas q (count K) (repeats K) D (probes target R i) A (step K) b).comp (measurable_pi_apply i)
  simpa only [replies,closer,Set.preimage,Set.mem_singleton_iff,decide_eq_true_eq,Pi.sub_apply] using
    (measurableSet_lt (f:=fun _ => τ) measurable_const ((MS true).sub (MS false)))

instance stage_probability (q m K : ℕ) [NeZero q] (D : E n ≃L[ℝ] E n)
    {r : ℝ} (hr : 0<r) (s : ℝ) : IsProbabilityMeasure (stageLaw q m K D hr s) := by
  unfold stageLaw law BDDEmpirical.probes
  haveI (i : Queries (count K) × Fin (repeats K)) : IsProbabilityMeasure
      (BDDPublicDecision.sampleLaw q m D (mul_pos (Real.exp_pos (BDDGrid.times (count K) (step K) i.1.2)) hr) s) := by
    dsimp [BDDPublicDecision.sampleLaw]; infer_instance
  infer_instance

def next (q m K : ℕ) [NeZero q] (D : E n ≃L[ℝ] E n) {r : ℝ} (hr : 0<r) (s κ ε : ℝ)
    (A : Set (Input q n m (ZMod q))) (R : ℝ) (target : E n) : PMF (E n) :=
  let reads := (stageLaw q m K D hr s).map (replies q m K D target R κ ε A)
  haveI : IsProbabilityMeasure reads := isProbabilityMeasure_map (replies_meas q m K D target R κ ε A).aemeasurable
  reads.toPMF.map fun a => target-estimate n R a

private theorem next_law (q m K : ℕ) [NeZero q] (D : E n ≃L[ℝ] E n) {r : ℝ} (hr : 0<r) (s κ ε : ℝ)
    (A : Set (Input q n m (ZMod q))) (R : ℝ) (target : E n) {S : Set (E n)} (ms : MeasurableSet S) :
    (next q m K D hr s κ ε A R target).toMeasure S =
    (stageLaw q m K D hr s) (stage q m K D target R κ ε A ⁻¹' S) := by
  have update : Measurable (fun a : Index n → Bool => target-estimate n R a) := Measurable.of_discrete
  unfold next
  rw [PMF.toMeasure_map_apply _ _ _ update ms,Measure.toPMF_toMeasure,Measure.map_apply (replies_meas ..) (update ms)]
  rfl

def walk {X : Type*} (next : ℕ → X → PMF X) (start : X) : ℕ → PMF X
  | 0 => PMF.pure start
  | j+1 => (walk next start j).bind (next j)

theorem transport {X : Type*} [MeasurableSpace X] (p : PMF X) (f : X → PMF X)
    {s t : Set X} (sM : MeasurableSet s) (tM : MeasurableSet t) {δ : ℝ≥0∞}
    (risk : ∀ x ∉ s, (f x).toMeasure t ≤ δ) :
    (p.bind f).toMeasure t ≤ p.toMeasure s+δ := by
  classical
  rw [p.toMeasure_bind_apply f t tM, p.toMeasure_apply sM]
  calc
    _ ≤ ∑' x, (s.indicator p x+p x*δ) := ENNReal.tsum_le_tsum fun x => by
      by_cases present : x ∈ s
      · rw [Set.indicator_of_mem present]
        exact (mul_le_of_le_one_right' (prob_le_one : (f x).toMeasure t ≤ 1)).trans (le_add_right le_rfl)
      · rw [Set.indicator_of_notMem present,zero_add]
        exact mul_le_mul_left' (risk x present) _
    _ = _ := by rw [ENNReal.tsum_add,ENNReal.tsum_mul_right,p.tsum_coe,one_mul]

theorem accumulated {X : Type*} [MeasurableSpace X] (update : ℕ → X → PMF X) (start : X)
    (bad : ℕ → Set X) (meas : ∀ j, MeasurableSet (bad j)) (valid : start ∉ bad 0)
    {δ : ℝ≥0∞} {L : ℕ} (one : ∀ j<L, ∀ x ∉ bad j, (update j x).toMeasure (bad (j+1)) ≤ δ) :
    (walk update start L).toMeasure (bad L) ≤ L*δ := by
  induction L with
  | zero => simp [walk,PMF.toMeasure_pure,Measure.dirac_apply' _ (meas 0),valid]
  | succ j ih =>
    have prev := ih (fun i hi => one i (Nat.lt_trans hi (Nat.lt_succ_self j)))
    exact (transport _ _ (meas j) (meas _) (one j (Nat.lt_succ_self j))).trans
      (by simpa [Nat.cast_succ,add_mul] using add_le_add_left prev δ)

def radiusAt (R : ℝ) (j : ℕ) : ℝ := R/2^j

private theorem radius_succ (R : ℝ) (j : ℕ) : radiusAt R (j+1) = radiusAt R j/2 := by
  unfold radiusAt; rw [pow_succ,div_div]

private theorem radius_anti {R : ℝ} (hr : 0 ≤ R) {i j : ℕ} (ij : i ≤ j) :
    radiusAt R j ≤ radiusAt R i :=
  div_le_div_of_nonneg_left hr (by positivity) (pow_le_pow_right₀ (by norm_num) ij)

def algorithm (q m K : ℕ) [NeZero q] (D : E n ≃L[ℝ] E n) {r : ℝ} (hr : 0<r)
    (s κ ε : ℝ) (A : Set (Input q n m (ZMod q))) (R : ℝ) (target : E n) (steps : ℕ) : PMF (E n) :=
  walk (fun j => next q m K D hr s κ ε A (radiusAt R j)) target steps

/-- Adaptively halve the current public error radius L times. The bound
on the smallest tested scale suffices for the entire walk. -/
theorem localized (q n m K L : ℕ) [NeZero q] (A : Set (Input q n m (ZMod q)))
    {C α r ξ ε κ R : ℝ} (hc : 1 < C) (ha : 0 < α) (hr : 0 < r)
    (hξ : 0 ≤ ξ) (wr : C*(q:ℝ)*ξ ≤ r) (he : 0 ≤ ε) (he1 : ε < 1)
    (D : E n ≃L[ℝ] E n) (smooth : SmoothingAt (lattice D) ξ ε) (z : IVec n)
    (target : E n) (rpos : 0 < R) (cap : ‖target-freq D z‖ ≤ R)
    (outer : 6*R ≤ BDDOHCP.radius C α q r)
    (floor : Real.exp (-(κ/2)) ≤ (r/(q:ℝ))^2*(2*radiusAt R (L-1))^2)
    (k1 : 1 ≤ κ) (kn : 2*(n:ℝ) ≤ κ) (km : 2*(m:ℝ) ≤ κ)
    (hK : 64 ≤ K) (hm : m ≤ K) (kc : κ ≤ K) (ec : ε ≤ 1/(K:ℝ)^26)
    (hn : 0 < n) (budget : 36*n ≤ K)
    (adv : 1/(K:ℝ) ≤ |BDDDecision.acceptance q n m α A-BDDResponse.null q n m A|) :
    (algorithm q m K D hr (α/C) κ ε A R target L).toMeasure.real
      {y | radiusAt R L < ‖y-freq D z‖} ≤ L*((n*(8*n+1):ℕ)*(1/(K:ℝ)^4)) := by
  let bad := fun j => {y : E n | radiusAt R j < ‖y-freq D z‖}
  have M (j) : MeasurableSet (bad j) := measurableSet_lt measurable_const (measurable_id.sub measurable_const).norm
  let δ : ℝ := (n*(8*n+1):ℕ)*(1/(K:ℝ)^4)
  have δ0 : 0 ≤ δ := by dsimp [δ]; positivity
  have steps := accumulated (fun j => next q m K D hr (α/C) κ ε A (radiusAt R j)) target bad M
    (by simpa [bad,radiusAt] using not_lt_of_ge cap) (δ:=ENNReal.ofReal δ) (L:=L) (by
      intro j hj y valid
      have g : 0 < radiusAt R j := by unfold radiusAt; positivity
      have upper : radiusAt R j ≤ R := by simpa [radiusAt] using radius_anti rpos.le (Nat.zero_le j)
      have lower := radius_anti rpos.le (show j ≤ L-1 by omega)
      have lower0 : 0 ≤ radiusAt R (L-1) := by unfold radiusAt; positivity
      have hh := contraction q n m K A hc ha hr hξ wr he he1 D smooth z y g (le_of_not_gt valid)
        ((mul_le_mul_of_nonneg_left upper (by norm_num)).trans outer)
        (floor.trans (mul_le_mul_of_nonneg_left (pow_le_pow_left₀ (by positivity) (mul_le_mul_of_nonneg_left lower
          (by norm_num : (0:ℝ) ≤ 2)) 2) (sq_nonneg _))) k1 kn km hK hm kc ec hn budget adv
      rw [next_law _ _ _ _ _ _ _ _ _ _ _ (M _)]
      apply (ENNReal.le_ofReal_iff_toReal_le (measure_ne_top _ _) δ0).mpr
      simpa only [bad, radius_succ, Set.preimage_setOf_eq, measureReal_def] using hh)
  have bound := ENNReal.toReal_mono (by finiteness) steps
  simpa only [algorithm,measureReal_def,bad,ENNReal.toReal_mul,ENNReal.toReal_natCast,
    ENNReal.toReal_ofReal δ0] using bound

/-- Public coordinate decoder in the primal basis dual to the input DGS basis. -/
def decode (D : E n ≃L[ℝ] E n) (x : E n) : IVec n :=
  fun i => round (D.toContinuousLinearMap.adjoint x i)

theorem decode_near (D : E n ≃L[ℝ] E n) (x : E n) (z : IVec n)
    (near : ‖D.toContinuousLinearMap.adjoint‖*‖x-freq D z‖ < 1/2) : decode D x = z := by
  let T := D.toContinuousLinearMap.adjoint
  have inv : T (freq D z) = ints z := by
    apply ext_inner_left ℝ; intro y
    simp only [T,freq,ContinuousLinearMap.adjoint_inner_right,ContinuousLinearEquiv.coe_coe,
      ContinuousLinearEquiv.symm_apply_apply]
  funext i
  have coord := PiLp.norm_apply_le (p:=2) (T (x-freq D z)) i
  have point := (coord.trans (T.le_opNorm _)).trans_lt near
  rw [map_sub,inv] at point
  change |T x i-(z i:ℝ)| < 1/2 at point
  rw [decode,round_eq,Int.floor_eq_iff]
  constructor <;> linarith only [(abs_lt.mp point).1,(abs_lt.mp point).2]

/-- Convert the localization law to an integer-coordinate decoding failure
bound using the public DGS basis and the requested number of halvings. -/
theorem decoded {K L : ℕ} {R : ℝ} (D : E n ≃L[ℝ] E n) (z : IVec n) (p : PMF (E n))
    (fine : ‖D.toContinuousLinearMap.adjoint‖*radiusAt R L < 1/2)
    (localized : p.toMeasure.real {y | radiusAt R L < ‖y-freq D z‖} ≤ L*((n*(8*n+1):ℕ)*(1/(K:ℝ)^4))) :
    p.toMeasure.real {y | decode D y ≠ z} ≤ L*((n*(8*n+1):ℕ)*(1/(K:ℝ)^4)) := by
  apply (measureReal_mono (s₂:={y | radiusAt R L < ‖y-freq D z‖}) ?_).trans localized
  intro y failure; by_contra! cap
  exact failure (decode_near D y z ((mul_le_mul_of_nonneg_left (le_of_not_gt cap) (norm_nonneg _)).trans_lt fine))

/-- End-to-end sampling and decoding on the certified radius window. -/
theorem algorithm_decodes (q n m K L : ℕ) [NeZero q] (A : Set (Input q n m (ZMod q)))
    {C α r ξ ε κ R : ℝ} (hc : 1 < C) (ha : 0 < α) (hr : 0 < r)
    (hξ : 0 ≤ ξ) (wr : C*(q:ℝ)*ξ ≤ r) (he : 0 ≤ ε) (he1 : ε < 1)
    (D : E n ≃L[ℝ] E n) (smooth : SmoothingAt (lattice D) ξ ε) (z : IVec n)
    (target : E n) (rpos : 0 < R) (cap : ‖target-freq D z‖ ≤ R)
    (outer : 6*R ≤ BDDOHCP.radius C α q r)
    (floor : Real.exp (-(κ/2)) ≤ (r/(q:ℝ))^2*(2*radiusAt R (L-1))^2)
    (k1 : 1 ≤ κ) (kn : 2*(n:ℝ) ≤ κ) (km : 2*(m:ℝ) ≤ κ)
    (hK : 64 ≤ K) (hm : m ≤ K) (kc : κ ≤ K) (ec : ε ≤ 1/(K:ℝ)^26)
    (hn : 0 < n) (budget : 36*n ≤ K)
    (adv : 1/(K:ℝ) ≤ |BDDDecision.acceptance q n m α A-BDDResponse.null q n m A|)
    (fine : ‖D.toContinuousLinearMap.adjoint‖*radiusAt R L < 1/2) :
    (algorithm q m K D hr (α/C) κ ε A R target L).toMeasure.real
      {y | decode D y ≠ z} ≤ L*((n*(8*n+1):ℕ)*(1/(K:ℝ)^4)) :=
  decoded D z _ fine (localized q n m K L A hc ha hr hξ wr he he1 D smooth z target rpos cap outer floor
    k1 kn km hK hm kc ec hn budget adv)

/-- Public number of contractions sufficient for coordinate rounding. -/
def rounds (D : E n ≃L[ℝ] E n) (R : ℝ) : ℕ :=
  ⌈Real.log (1+2*‖D.toContinuousLinearMap.adjoint‖*R)/Real.log 2⌉₊

private theorem rounds_fine (D : E n ≃L[ℝ] E n) {R : ℝ} (hR : 0<R) :
    ‖D.toContinuousLinearMap.adjoint‖*radiusAt R (rounds D R) < 1/2 := by
  let d := ‖D.toContinuousLinearMap.adjoint‖
  have dp : 0 ≤ d := norm_nonneg _
  have l2 : 0 < Real.log 2 := Real.log_pos (by norm_num)
  have ceiling := (div_le_iff₀ l2).mp (Nat.le_ceil (Real.log (1+2*d*R)/Real.log 2))
  change Real.log (1+2*d*R) ≤ (rounds D R:ℝ)*Real.log 2 at ceiling
  rw [mul_comm (rounds D R:ℝ) (Real.log 2)] at ceiling
  have es := Real.exp_le_exp.mpr ceiling
  rw [Real.exp_log (by positivity),←Real.rpow_def_of_pos (by norm_num : (0:ℝ)<2),Real.rpow_natCast] at es
  change d*(R/2^(rounds D R)) < _
  rw [←mul_div_assoc]
  apply (div_lt_iff₀ (by positivity)).mpr
  linarith only [es]

/-- Public decay parameter at the finest scale the walk will query. -/
def precision (q n m L : ℕ) (r R : ℝ) :=
  max (max 1 (2*(n:ℝ))) (max (2*(m:ℝ)) (-2*Real.log ((r/(q:ℝ))^2*(2*radiusAt R (L-1))^2)))

theorem precision_bounds (q n m L : ℕ) [NeZero q] {r R : ℝ} (hr : 0<r) (hR : 0<R) :
    let κ := precision q n m L r R
    1 ≤ κ ∧ 2*(n:ℝ) ≤ κ ∧ 2*(m:ℝ) ≤ κ ∧
      Real.exp (-(κ/2)) ≤ (r/(q:ℝ))^2*(2*radiusAt R (L-1))^2 := by
  intro κ
  have qpos : (0:ℝ)<q := by exact_mod_cast Nat.pos_of_ne_zero (NeZero.ne q)
  have b : 0 < (r/(q:ℝ))^2*(2*radiusAt R (L-1))^2 := by unfold radiusAt; positivity
  have c := (le_max_right (2*(m:ℝ)) (-2*Real.log ((r/(q:ℝ))^2*(2*radiusAt R (L-1))^2))).trans
    (le_max_right (max 1 (2*(n:ℝ))) _)
  refine ⟨(le_max_left ..).trans (le_max_left ..),(le_max_right ..).trans (le_max_left ..),
    (le_max_left ..).trans (le_max_right ..),?_⟩
  apply (Real.exp_le_exp.mpr ?_).trans_eq (Real.exp_log b)
  dsimp only [κ,precision]; linarith only [c]

/-- Integer decoding from the decision procedure with publicly chosen
precision and round count. The initial target may be anywhere in the
specified reduced-radius ball, including at the lattice point. -/
theorem public_decoder (q n m K : ℕ) [NeZero q] (A : Set (Input q n m (ZMod q)))
    {C α r ξ ε R : ℝ} (hc : 1 < C) (ha : 0 < α) (hr : 0 < r)
    (hξ : 0 ≤ ξ) (wr : C*(q:ℝ)*ξ ≤ r) (he : 0 ≤ ε) (he1 : ε < 1)
    (D : E n ≃L[ℝ] E n) (smooth : SmoothingAt (lattice D) ξ ε) (z : IVec n)
    (target : E n) (rpos : 0 < R) (cap : ‖target-freq D z‖ ≤ R)
    (outer : 6*R ≤ BDDOHCP.radius C α q r) (hK : 64 ≤ K) (hm : m ≤ K)
    (kc : precision q n m (rounds D R) r R ≤ K) (ec : ε ≤ 1/(K:ℝ)^26)
    (hn : 0 < n) (budget : 36*n ≤ K)
    (adv : 1/(K:ℝ) ≤ |BDDDecision.acceptance q n m α A-BDDResponse.null q n m A|) :
    let L := rounds D R
    let κ := precision q n m L r R
    (algorithm q m K D hr (α/C) κ ε A R target L).toMeasure.real
      {y | decode D y ≠ z} ≤ L*((n*(8*n+1):ℕ)*(1/(K:ℝ)^4)) := by
  intro L κ
  have ks := precision_bounds q n m L hr rpos
  exact algorithm_decodes q n m K L A hc ha hr hξ wr he he1 D smooth z target rpos cap outer ks.2.2.2
    ks.1 ks.2.1 ks.2.2.1 hK hm kc ec hn budget adv (rounds_fine D rpos)

end
end Frodo.Security.Lattice.BDDWalk

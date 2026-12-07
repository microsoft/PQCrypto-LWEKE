import SecurityProofs.Lattice.Wrapped
import SecurityProofs.Lattice.PublicDecision
import SecurityProofs.Lattice.Localization

/-! Probability of a rounding change when the scalar input to a public BDD
row has bounded numerical error. A lattice sample and the shared mask
determine a translation, while the scalar Gaussian is independent. -/
namespace Frodo.Security.Lattice.BDDRoundingPrecision
open MeasureTheory ProbabilityTheory Set BDDBasisMetric BDDPublicDecision BDDCovariance
open scoped ENNReal InnerProductSpace symmDiff
noncomputable section

/-- The Gaussian on the unit circle has density at most one plus its
nonzero dual Gaussian mass. This holds for every positive width. -/
theorem wrapped_ball {s : ℝ} (hs : 0<s) (c : UnitAddCircle) {H : ℝ} (hH : 0≤H) :
    (gaussian s).real (((↑) : ℝ → UnitAddCircle) ⁻¹' Metric.closedBall c H) ≤
      (1+BDDRankOne.dualTail (s^2))*(2*H) := by
  let f := ((↑) : ℝ → UnitAddCircle)
  let B := Metric.closedBall c H
  have mb : MeasurableSet B := Metric.isClosed_closedBall.measurableSet
  have mf : Measurable f := AddCircle.measurable_mk'
  let C := 1+BDDRankOne.dualTail (s^2)
  have bnd (x : ℝ) : BDDRankOne.mass (s^2) (-x) ≤ C := by
    have h := (abs_le.mp (BDDRankOne.smoothing (sq_pos_of_pos hs) (-x))).2
    dsimp [C]; linarith
  have c0 : 0≤C := by
    apply le_trans _ (bnd 0); unfold BDDRankOne.mass; positivity
  have eq := congrArg (fun μ : Measure UnitAddCircle => μ B) (BDDWrapped.wrapped_law hs 0)
  change (gaussian s).map f B = (BDDProduct.weighted (BDDWrapped.base 0) _).map f B at eq
  rw [Measure.map_apply mf mb,Measure.map_apply mf mb] at eq
  have mp : MeasurePreserving f (BDDWrapped.base 0) volume := AddCircle.measurePreserving_mk 1 0
  have vol := mp.measure_preimage mb.nullMeasurableSet
  have le : (gaussian s) (f ⁻¹' B) ≤ ENNReal.ofReal (C*(2*H)) := by
    rw [eq,BDDProduct.weighted,withDensity_apply _ (mf mb),ENNReal.ofReal_mul c0]
    calc
      _ ≤ ∫⁻ _ in f ⁻¹' B, ENNReal.ofReal C ∂BDDWrapped.base 0 :=
        lintegral_mono fun x => ENNReal.ofReal_le_ofReal (bnd x)
      _ = ENNReal.ofReal C*volume B := by simp [vol]
      _ ≤ _ := by
        apply mul_le_mul_left'; change volume (Metric.closedBall c H) ≤ _
        rw [AddCircle.volume_closedBall]; exact ENNReal.ofReal_le_ofReal (min_le_right _ _)
  exact (ENNReal.le_ofReal_iff_toReal_le (measure_ne_top _ _) (mul_nonneg c0 (by positivity))).mp le

/-- In scaled coordinates the rounding boundaries form the integers after
adding one half. -/
def boundary (q : ℕ) (z h : ℝ) : Set ℝ :=
  (fun e : ℝ => (((q:ℝ)*e:ℝ) : UnitAddCircle)) ⁻¹'
    Metric.closedBall (((-((q:ℝ)*z+1/2):ℝ)) : UnitAddCircle) (q*h)

theorem boundary_mass (q : ℕ) [NeZero q] {s h : ℝ} (hs : 0<s) (hh : 0≤h) (z : ℝ) :
    (gaussian s).real (boundary q z h) ≤ (1+BDDRankOne.dualTail ((s*q)^2))*(2*(q*h)) := by
  have qm : Measurable (fun e : ℝ => (q:ℝ)*e) := measurable_const.mul measurable_id
  have pos : 0<(q:ℝ) := by exact_mod_cast Nat.pos_of_ne_zero (NeZero.ne q)
  have mp : MeasurePreserving (fun e : ℝ => (q:ℝ)*e) (gaussian s) (gaussian (s*q)) := by
    refine ⟨qm, ?_⟩
    unfold gaussian
    refine (gaussianReal_map_const_mul (q : ℝ)).trans ?_
    congr 1
    · simp
    · ext; change (q:ℝ)^2*(s^2/(2*Real.pi)) = (s*q)^2/(2*Real.pi); ring
  have mb : MeasurableSet (((↑) : ℝ → UnitAddCircle) ⁻¹' Metric.closedBall
    ((-(q*z+1/2):ℝ):UnitAddCircle) (q*h)) := AddCircle.measurable_mk' Metric.isClosed_closedBall.measurableSet
  exact (congrArg ENNReal.toReal (mp.measure_preimage mb.nullMeasurableSet)).le.trans
    (wrapped_ball (mul_pos hs pos) _ (mul_nonneg pos.le hh))

private theorem near_floor {u v H : ℝ} (he : |u-v|≤H) (diff : ⌊u⌋ ≠ ⌊v⌋) :
    |u-round u| ≤ H := by
  rcases lt_or_gt_of_ne diff with lt|gt
  · apply (round_le u (⌊u⌋+1)).trans
    have L : ((⌊u⌋:ℤ):ℝ)+1 ≤ ⌊v⌋ := by exact_mod_cast lt
    have R := Int.floor_le v
    have U := Int.lt_floor_add_one u
    push_cast
    rw [abs_of_nonpos (by linarith)]
    linarith [(abs_le.mp he).1]
  · apply (round_le u ⌊u⌋).trans
    have L : ((⌊v⌋:ℤ):ℝ)+1 ≤ ⌊u⌋ := by exact_mod_cast gt
    have R := Int.lt_floor_add_one v
    rw [abs_of_nonneg (sub_nonneg.mpr (Int.floor_le u))]
    linarith [(abs_le.mp he).2]

theorem changed (q : ℕ) {z e y h : ℝ} (he : |z+e-y|≤h)
    (diff : discretize q (z+e) ≠ discretize q y) : e ∈ boundary q z h := by
  let u := (q:ℝ)*(z+e)+1/2
  let v := (q:ℝ)*y+1/2
  have ne : ⌊u⌋ ≠ ⌊v⌋ := by
    contrapose! diff
    simp only [discretize,round_eq,u,v,diff]
  have small : |u-v| ≤ q*h := by
    rw [show u-v = (q:ℝ)*(z+e-y) by dsimp [u,v]; ring,abs_mul,abs_of_nonneg (Nat.cast_nonneg _)]
    exact mul_le_mul_of_nonneg_left he (Nat.cast_nonneg _)
  change dist (((q:ℝ)*e:ℝ):UnitAddCircle) (((-((q:ℝ)*z+1/2):ℝ)) : UnitAddCircle) ≤ _
  rw [dist_eq_norm,←AddCircle.coe_sub,UnitAddCircle.norm_eq]
  simpa only [show (q:ℝ)*e-(-(q*z+1/2)) = u by dsimp [u];ring] using near_floor small ne

private theorem section_bound {I Y : Type*} [MeasurableSpace I] [MeasurableSpace Y]
    (μ : Measure I) (ν : Measure Y) [IsProbabilityMeasure μ] [IsProbabilityMeasure ν]
    {S : Set (I × Y)} (ms : MeasurableSet S) {c : ℝ} (cap : ∀ i, ν.real (Prod.mk i ⁻¹' S) ≤ c) :
    (μ.prod ν).real S ≤ c := by
  have h := BDDDecision.compare_sections μ ν ν S ms ∅ MeasurableSet.empty (δ:=c)
    (fun i => by simpa [abs_of_nonneg measureReal_nonneg] using cap i)
  simpa [abs_of_nonneg measureReal_nonneg] using h

/-- The exact scalar phase computed from the public target and shared mask,
before addition of independent scalar noise. -/
def offset (q : ℕ) (D : E n ≃L[ℝ] E n) (target : E n) (mask : BDDActualRows.Row q n) (k : IVec n) : ℝ :=
  ⟪D (ints k), target + freq D (fun i => ((mask i).val : ℤ))⟫_ℝ / q

def argument (q : ℕ) (D : E n ≃L[ℝ] E n) (target : E n) (u : BDDPublicDecision.Tapes q n m) (i : Fin m) : ℝ :=
  offset q D target u.1 (u.2 i).1+(u.2 i).2

private theorem argument_meas (q : ℕ) [NeZero q] (D : E n ≃L[ℝ] E n) (target : E n) (i : Fin m) :
    Measurable (fun t : BDDPublicDecision.Tapes q n m => argument q D target t i) := by
  have mi : Measurable (fun t : BDDPublicDecision.Tapes q n m => t.2 i) :=
    (measurable_pi_apply i).comp measurable_snd
  exact ((Measurable.of_discrete (f:=fun b : BDDActualRows.Row q n × IVec n =>
    offset q D target b.1 b.2)).comp (measurable_fst.prodMk (measurable_fst.comp mi))).add
      (measurable_snd.comp mi)

def render (q : ℕ) (v : BDDPublicDecision.Tapes q n m → Fin m → ℝ) (u : BDDPublicDecision.Tapes q n m) :
    Input q n m (ZMod q) := (fun i => BDDDGSFiber.row q (u.2 i).1, fun i => discretize q (v u i))

private theorem render_meas (q : ℕ) [NeZero q] (v : BDDPublicDecision.Tapes q n m → Fin m → ℝ)
    (mv : ∀ i, Measurable (fun u => v u i)) : Measurable (render q v) := by
  apply Measurable.prodMk
  · apply measurable_pi_lambda
    intro i
    exact (Measurable.of_discrete (f:=BDDDGSFiber.row q)).comp
      (measurable_fst.comp ((measurable_pi_apply i).comp measurable_snd))
  · exact measurable_pi_lambda (fun i => (discretize_measurable q).comp (mv i))

/-- An arbitrary measurable approximant may depend on the entire tape. A
uniform absolute error h before q-scaling changes the acceptance of any
joint test of the actual m-row public instance by at most m times the
Gaussian boundary probability. -/
theorem acceptance (q m : ℕ) [NeZero q] (D : E n ≃L[ℝ] E n) (target : E n)
    {R s h : ℝ} (hR : 0<R) (hs : 0<s) (hh : 0≤h)
    (v : BDDPublicDecision.Tapes q n m → Fin m → ℝ) (mv : ∀ i, Measurable (fun u => v u i))
    (accurate : ∀ u i, |argument q D target u i-v u i|≤h) (A : Set (Input q n m (ZMod q))) :
    |BDDPublicDecision.acceptance q m D hR s target A -
      (sampleLaw q m D hR s).real (render q v ⁻¹' A)| ≤
      m*((1+BDDRankOne.dualTail ((s*q)^2))*(2*(q*h))) := by
  classical
  let μ := (BDDDGSFiber.law D R hR).toMeasure.prod (gaussian s)
  let P := Measure.pi (fun _ : Fin m => μ)
  let k := (1+BDDRankOne.dualTail ((s*q)^2))*(2*(q*h))
  let u := argument (m:=m) q D target
  have mu (i : Fin m) := argument_meas q D target i
  let A₀ := render q u ⁻¹' A
  let A₁ := render q v ⁻¹' A
  have mA := A.toFinite.measurableSet
  have m₀ : MeasurableSet A₀ := render_meas _ _ mu mA
  have m₁ : MeasurableSet A₁ := render_meas _ _ mv mA
  apply BDDDecision.compare_sections (uniformLaw (BDDActualRows.Row q n)) P P A₀ m₀ A₁ m₁
  intro mask
  let B := fun w : IVec n × ℝ => w.2 ∈ boundary q (offset q D target mask w.1) h
  have mb : MeasurableSet {w | B w} := by
    change MeasurableSet {w : IVec n × ℝ | dist ((((q:ℝ)*w.2:ℝ)):UnitAddCircle)
      ((-((q:ℝ)*offset q D target mask w.1+1/2):ℝ):UnitAddCircle) ≤ q*h}
    apply measurableSet_le _ measurable_const
    apply Measurable.dist
    · exact AddCircle.measurable_mk'.comp (measurable_const.mul measurable_snd)
    · exact AddCircle.measurable_mk'.comp ((Measurable.of_discrete (f:=fun k =>
        -((q:ℝ)*offset q D target mask k+1/2))).comp measurable_fst)
  have risk : μ.real {w | B w} ≤ k := section_bound _ _ mb (fun w =>
    boundary_mass q hs hh (offset q D target mask w))
  have cap := BDDLocalization.union_coordinates μ (fun _ : Fin m => {w | B w}) (fun _ => risk)
  apply (abs_measureReal_sub_le_measureReal_symmDiff
    (measurable_prodMk_left m₀).nullMeasurableSet (measurable_prodMk_left m₁).nullMeasurableSet).trans
  apply (measureReal_mono (μ:=P) (s₂:={t | ∃ i, B (t i)}) ?_).trans (by simpa [P] using cap)
  intro t diff
  change ∃ i, B (t i)
  by_contra! safe
  have eq : render q u (mask,t) = render q v (mask,t) := by
    apply Prod.ext
    · rfl
    funext i
    by_contra ne
    exact safe i (changed q (accurate (mask,t) i) ne)
  have d := mem_symmDiff.mp diff
  change (_ ∈ A ∧ _ ∉ A) ∨ (_ ∈ A ∧ _ ∉ A) at d
  rw [eq] at d
  rcases d with d|d
  · exact d.2 d.1
  · exact d.2 d.1

/-- The stored integer counts units of size 2⁻ᵇ, including for negative phases. -/
def dyadicWord (b : ℕ) (x : ℝ) : ℤ := ⌊(2:ℝ)^b*x⌋
def dyadicValue (b : ℕ) (x : ℝ) : ℝ := (dyadicWord b x : ℝ)/(2:ℝ)^b

theorem dyadic_error (b : ℕ) (x : ℝ) : |x-dyadicValue b x| ≤ ((2:ℝ)^b)⁻¹ := by
  have pos : 0 < (2:ℝ)^b := by positivity
  have lo := Int.floor_le ((2:ℝ)^b*x)
  have hi := Int.lt_floor_add_one ((2:ℝ)^b*x)
  unfold dyadicValue dyadicWord
  have h := (div_le_iff₀ pos).mpr (by linarith : (⌊(2:ℝ)^b*x⌋:ℝ) ≤ x*2^b)
  rw [abs_of_nonneg (sub_nonneg.mpr h)]
  rw [sub_le_iff_le_add,←one_div,←add_div]
  apply (le_div_iff₀ pos).mpr
  linarith

/-- Quantizing each public phase to b fractional bits changes the acceptance
probability of any decision test by an explicit exponentially decaying term. -/
theorem dyadic_acceptance (q m b : ℕ) [NeZero q] (D : E n ≃L[ℝ] E n) (target : E n)
    {R s : ℝ} (hR : 0<R) (hs : 0<s) (A : Set (Input q n m (ZMod q))) :
    |BDDPublicDecision.acceptance q m D hR s target A -
      (sampleLaw q m D hR s).real (render q (fun u i => dyadicValue b (argument q D target u i)) ⁻¹' A)| ≤
      m*((1+BDDRankOne.dualTail ((s*q)^2))*(2*(q*((2:ℝ)^b)⁻¹))) := by
  apply acceptance q m D target hR hs (by positivity)
  · intro i
    have ma := argument_meas q D target i
    exact ((Measurable.of_discrete (f:=fun k : ℤ => (k:ℝ))).comp
      (Int.measurable_floor.comp (measurable_const.mul ma))).div_const _
  · intro t i; exact dyadic_error b _

/-- Decision-LWE comparison for the approximated scalar inputs on the
actual DGS tapes. The first term is the finite-precision loss. The second
term is the existing statistical error of the exact PRS row generator. -/
theorem decision (q : ℕ) [NeZero q] {C α r R η ε h : ℝ} (hc : 1<C) (ha : 0<α)
    (hr : 0<r) (hR : r≤R) (hη : 0≤η) (width : C*(q:ℝ)*η≤r) (he : 0≤ε) (he1 : ε<1)
    (D : E n ≃L[ℝ] E n) (smooth : SmoothingAt (lattice D) η ε) (z : IVec n) (x : E n)
    (near : ‖x‖≤BDDOHCP.radius C α q r) (m : ℕ) (hh : 0≤h)
    (v : BDDPublicDecision.Tapes q n m → Fin m → ℝ) (mv : ∀ i, Measurable (fun u => v u i))
    (accurate : ∀ u i, |argument q D (freq D z+x) u i-v u i|≤h) (A : Set (Input q n m (ZMod q))) :
    let s := α/C
    let a := (s*q)^2
    |(sampleLaw q m D (hr.trans_le hR) s).real (render q v ⁻¹' A) -
      BDDDecision.acceptance q n m (Real.sqrt (BDDKernel.variance R s ((q:ℝ)⁻¹ • x))) A| ≤
      m*((1+2*Real.exp (-Real.pi*a)/(1-Real.exp (-Real.pi*a)))*(2*(q*h))) + m*(2*ε/(1+ε)) := by
  intro s a
  have hs : 0<s := div_pos ha (zero_lt_one.trans hc)
  have pos : 0<(q:ℝ) := by exact_mod_cast Nat.pos_of_ne_zero (NeZero.ne q)
  have hl := acceptance q m D (freq D z+x) (hr.trans_le hR) hs hh v mv accurate A
  rw [abs_sub_comm] at hl
  have hg := BDDSeparable.dual_le_geometric (sq_pos_of_pos (mul_pos hs pos))
  have hl' := hl.trans (mul_le_mul_of_nonneg_left
    (mul_le_mul_of_nonneg_right (add_le_add_right hg 1) (by positivity : 0≤2*((q:ℝ)*h))) (Nat.cast_nonneg m))
  exact (abs_sub_le _ (BDDPublicDecision.acceptance q m D (hr.trans_le hR) s (freq D z+x) A) _).trans
    (add_le_add hl' (BDDPublicDecision.decision q hc ha hr hR hη width he he1 D smooth z x near m A))

end
end Frodo.Security.Lattice.BDDRoundingPrecision

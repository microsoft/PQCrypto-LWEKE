import SecurityProofs.Lattice.GridBudget

/-! Localization from public symmetric coordinate probes. Each coordinate
is bracketed on a finite grid. Both probes in every comparison stay at
distance between 2R and 6R from the hidden center, even when the current
point coincides with the center. -/
namespace Frodo.Security.Lattice.BDDLocalization
open BDDBasisMetric BDDCovariance BDDGridBudget BDDDirection MeasureTheory
open scoped InnerProductSpace
noncomputable section

abbrev Index (n : ℕ) := Fin n × Fin (8*n+1)

def spacing (n : ℕ) (R : ℝ) := R/(4*n)
def level (n : ℕ) (R : ℝ) (j : Fin (8*n+1)) := -R+BDDGrid.times (8*n) (spacing n R) j

def offset (R s : ℝ) (b : Bool) := (if b then -4*R else 4*R)-s

def probes (x : E n) (R : ℝ) (ij : Index n) (b : Bool) : E n :=
  x+EuclideanSpace.single ij.1 (offset R (level n R ij.2) b)

/-- Report the largest certified grid point, using -R at unmarked points. -/
def estimate (n : ℕ) (R : ℝ) (reply : Index n → Bool) : E n :=
  (coords n).symm fun i => Finset.univ.sup' Finset.univ_nonempty
    (fun j : Fin (8*n+1) => if reply (i,j) then level n R j else -R)

private theorem span {n : ℕ} (hn : 0<n) (R : ℝ) :
    BDDGrid.horizon (8*n) (spacing n R) = 2*R := by
  unfold BDDGrid.horizon spacing
  push_cast
  field_simp; ring

private theorem level_abs {n : ℕ} (hn : 0<n) {R : ℝ} (hr : 0<R) (j : Fin (8*n+1)) :
    |level n R j| ≤ R := by
  have h : 0 ≤ spacing n R := by unfold spacing; positivity
  have a : 0 ≤ BDDGrid.times (8*n) (spacing n R) j := mul_nonneg (Nat.cast_nonneg _) h
  have b := mul_le_mul_of_nonneg_right (Nat.cast_le (α:=ℝ).mpr (Nat.le_of_lt_succ j.isLt)) h
  change BDDGrid.times (8*n) (spacing n R) j ≤ BDDGrid.horizon (8*n) (spacing n R) at b
  rw [span hn] at b
  unfold level
  exact abs_le.mpr ⟨by linarith,by linarith⟩

theorem probe_range {n : ℕ} (hn : 0<n) (x : E n) {R : ℝ} (hr : 0<R) (cap : ‖x‖ ≤ R)
    (ij : Index n) (b : Bool) : 2*R ≤ ‖probes x R ij b‖ ∧ ‖probes x R ij b‖ ≤ 6*R := by
  have ss := abs_le.mp (level_abs hn hr ij.2)
  let y : E n := EuclideanSpace.single ij.1 (offset R (level n R ij.2) b)
  have yo : 3*R ≤ ‖y‖ ∧ ‖y‖ ≤ 5*R := by
    dsimp only [y]; rw [PiLp.norm_single, Real.norm_eq_abs]
    cases b <;> simp only [offset,Bool.false_eq_true,if_false,if_true]
    · rw [abs_of_nonneg (by linarith : 0 ≤ 4*R-level n R ij.2)]
      constructor <;> linarith
    · rw [abs_of_nonpos (by linarith : -4*R-level n R ij.2 ≤ 0)]
      constructor <;> linarith
  have rev : ‖y‖ ≤ ‖x‖+‖x+y‖ := by
    simpa only [neg_add_cancel_left,norm_neg] using norm_add_le (-x) (x+y)
  exact ⟨by change _ ≤ ‖x+y‖; linarith only [rev,yo.1,cap],
    (norm_add_le x y).trans (by linarith only [yo.2,cap])⟩

private theorem difference (x : E n) (R : ℝ) (ij : Index n) :
    ‖probes x R ij false‖^2 - ‖probes x R ij true‖^2 =
      16*R*(x ij.1-level n R ij.2) := by
  simp only [probes,norm_add_sq_real,EuclideanSpace.inner_single_right,PiLp.norm_single,
    Real.norm_eq_abs,sq_abs,starRingEnd_apply,star_trivial,offset,Bool.false_eq_true,if_false,if_true]
  ring

private theorem log_gap {a b R h : ℝ} (a0 : 0<a) (b0 : 0<b) (R0 : 0<R) (h0 : 0<h)
    (cap : a ≤ 6*R) (diff : 16*R*h ≤ a^2-b^2) : (2*h)/(9*R) ≤ Real.log (a/b) := by
  have ratio := Real.one_sub_inv_le_log_of_pos (pow_pos (div_pos a0 b0) 2)
  rw [Real.log_pow,←inv_pow,inv_div] at ratio
  have h1 : (16*R*h)/(a^2) ≤ 1-(b/a)^2 := by
    apply (div_le_iff₀ (by positivity : 0<a^2)).mpr
    convert diff using 1; field_simp
  have h2 : (16*R*h)/(36*R^2) ≤ (16*R*h)/(a^2) := by
    apply div_le_div_of_nonneg_left (by positivity) (by positivity)
    nlinarith only [sq_le_sq' (by linarith : -(6*R) ≤ a) cap]
  have eq : 2*((2*h)/(9*R))=(16*R*h)/(36*R^2) := by field_simp; ring
  linarith only [eq,h2.trans (h1.trans ratio)]

private theorem coordinate_bound {n : ℕ} (hn : 0<n) (x : E n) {R : ℝ} (hr : 0<R)
    (cap : ‖x‖ ≤ R) (reply : Index n → Bool)
    (lower : ∀ ij, reply ij = true → level n R ij.2 ≤ x ij.1)
    (upper : ∀ ij, level n R ij.2+spacing n R ≤ x ij.1 → reply ij = true) (i : Fin n) :
    |x i-estimate n R reply i| ≤ 2*spacing n R := by
  let h := spacing n R
  have h0 : 0<h := by dsimp [h,spacing]; positivity
  have cap' : |x i| ≤ R := (PiLp.norm_apply_le (p:=2) x i).trans cap
  have xr := abs_le.mp cap'
  let f := fun j : Fin (8*n+1) => if reply (i,j) then level n R j else -R
  let E := Finset.univ.sup' Finset.univ_nonempty f
  change |x i-E| ≤ 2*h
  have safe : E ≤ x i := by
    apply Finset.sup'_le; intro j _
    by_cases yes : reply (i,j) = true
    · simpa [f,yes] using lower (i,j) yes
    · simpa [f,yes] using xr.1
  rw [abs_of_nonneg (sub_nonneg.mpr safe)]
  have bottom : -R ≤ E := by
    have le := Finset.le_sup' f (Finset.mem_univ (0 : Fin (8*n+1)))
    have h0' : -R ≤ f 0 := by by_cases yes : reply (i,0) = true <;> simp [f, yes, level, BDDGrid.times]
    exact h0'.trans le
  by_cases start : x i-h+R < 0
  · linarith only [start,bottom,h0]
  obtain ⟨j,lo,hi⟩ := BDDGrid.previous h0 (le_of_not_gt start)
    (N:=8*n) (by rw [span hn]; linarith only [xr.2,h0])
  have mark := upper (i,j) (by change -R+BDDGrid.times (8*n) h j+h ≤ x i; linarith only [lo])
  have le := Finset.le_sup' f (Finset.mem_univ j)
  change f j ≤ E at le
  simp only [f,mark,if_true,level] at le
  linarith only [le,hi]

theorem contract {n K : ℕ} (hn : 0<n) (budget : 36*n ≤ K) (x : E n) {R : ℝ} (hr : 0<R)
    (cap : ‖x‖ ≤ R) (reply : Index n → Bool)
    (correct : ∀ ij, ¬((‖probes x R ij false‖ ≤ ‖probes x R ij true‖ ∧ reply ij = true) ∨
      (1/(K:ℝ) ≤ Real.log (‖probes x R ij false‖/‖probes x R ij true‖) ∧ reply ij = false))) :
    ‖x-estimate n R reply‖ ≤ R/2 := by
  have h0 : 0<spacing n R := by unfold spacing; positivity
  have bound (i : Fin n) := coordinate_bound hn x hr cap reply (by
      intro ij yes
      by_contra! neg
      have dd := difference x R ij
      have lt := mul_neg_of_pos_of_neg (by positivity : 0 < 16*R) (sub_neg.mpr neg)
      apply correct ij (Or.inl ⟨?_,yes⟩)
      nlinarith only [dd,lt,norm_nonneg (probes x R ij false),norm_nonneg (probes x R ij true)])
    (by
      intro ij sep
      by_contra! no
      have d := difference x R ij
      have a := probe_range hn x hr cap ij false
      have b := probe_range hn x hr cap ij true
      have gap := log_gap (by linarith only [hr,a.1]) (by linarith only [hr,b.1]) hr h0 a.2
        ((mul_le_mul_of_nonneg_left (by linarith only [sep] : spacing n R ≤ x ij.1-level n R ij.2)
          (by positivity : 0 ≤ 16*R)).trans_eq d.symm)
      have k : 0 < K := by omega
      have bgt : (36:ℝ)*n ≤ K := by exact_mod_cast budget
      have step : 1/(K:ℝ) ≤ (2*spacing n R)/(9*R) := by
        apply (one_div_le_one_div_of_le (by positivity : (0:ℝ)<36*n) bgt).trans
        calc
          _ ≤ 1/(18*(n:ℝ)) := one_div_le_one_div_of_le (by positivity) (by linarith [Nat.cast_nonneg (α:=ℝ) n])
          _ = _ := by unfold spacing; field_simp; ring
      exact correct ij (Or.inr ⟨step.trans gap,Bool.eq_false_iff.mpr no⟩)) i
  have sq : ‖x-estimate n R reply‖^2 ≤ n*(2*spacing n R)^2 := by
    rw [PiLp.norm_sq_eq_of_L2]
    calc
      _ ≤ ∑ _ : Fin n, (2*spacing n R)^2 := Finset.sum_le_sum fun i _ =>
        pow_le_pow_left₀ (norm_nonneg _) (bound i) 2
      _ = _ := by simp
  have ns : (1:ℝ) ≤ n := by exact_mod_cast hn
  have weak : (n:ℝ)*(2*spacing n R)^2 ≤ (R/2)^2 := by
    calc _ = (R/2)^2/(n:ℝ) := by unfold spacing; field_simp; ring
         _ ≤ _ := div_le_self (sq_nonneg _) ns
  nlinarith only [sq.trans weak,norm_nonneg (x-estimate n R reply),hr]

/-- Fresh-tape union bound for tests, allowing arbitrary bad sets. -/
theorem union_coordinates {I Ω : Type*} [Fintype I] [MeasurableSpace Ω]
    (μ : Measure Ω) [IsProbabilityMeasure μ] (bad : I → Set Ω) {ε : ℝ}
    (each : ∀ i, μ.real (bad i) ≤ ε) :
    (Measure.pi (fun _ : I => μ)).real {ω | ∃ i, ω i ∈ bad i} ≤ Fintype.card I * ε := by
  let P := Measure.pi (fun _ : I => μ)
  let U := fun i : I => (Function.eval i : (I → Ω) → Ω) ⁻¹' bad i
  rw [show {ω | ∃ i, ω i ∈ bad i} = ⋃ i, U i by ext; simp [U,Function.eval]]
  apply (measureReal_iUnion_fintype_le _).trans
  calc
    _ ≤ ∑ _ : I, ε := Finset.sum_le_sum fun i _ => by
      have c := BDDEmpirical.coordinate (fun _ : I => μ) i
      have lifted := Measure.le_map_apply (μ:=Measure.pi (fun _ : I => μ)) c.measurable.aemeasurable (bad i)
      rw [c.map_eq] at lifted
      exact (ENNReal.toReal_mono (measure_ne_top μ _) lifted).trans (each i)
    _ = _ := by simp

abbrev StageTape (q n m K : ℕ) := Index n → Tape q n m (count K) (repeats K)

def stageLaw (q m K : ℕ) [NeZero q] (D : E n ≃L[ℝ] E n) {r : ℝ} (hr : 0 < r) (s : ℝ) :
    Measure (StageTape q n m K) :=
  Measure.pi (fun _ : Index n => law q m (count K) (repeats K) D hr s (step K))

/-- The improved estimate of the hidden point, computed from the current
public target and replies to symmetric public queries. -/
def stage (q m K : ℕ) (D : E n ≃L[ℝ] E n) (target : E n) (R κ ε : ℝ)
    (A : Set (Input q n m (ZMod q))) (ω : StageTape q n m K) :=
  target-estimate n R (fun ij => closer q (count K) (repeats K) D (probes target R ij) A (step K)
    (BDDGrid.mesh (count K) (step K) m+2*error (BDDGrid.horizon (count K) (step K)) m κ (tolerance K) ε) (ω ij))

/-- One complete radius-halving stage. Only initial radius bounds and the
LWE/smoothing hypotheses enter. It makes n(8n+1) distance tests, each
with 2(K^32+1)K^84 calls to the m-sample decision procedure. -/
theorem contraction (q n m K : ℕ) [NeZero q] (A : Set (Input q n m (ZMod q)))
    {C α r ξ ε κ R : ℝ} (hc : 1 < C) (ha : 0 < α) (hr : 0 < r)
    (hξ : 0 ≤ ξ) (wr : C*(q:ℝ)*ξ ≤ r) (he : 0 ≤ ε) (he1 : ε < 1)
    (D : E n ≃L[ℝ] E n) (smooth : SmoothingAt (lattice D) ξ ε) (z : IVec n)
    (target : E n) (rpos : 0 < R) (cap : ‖target-freq D z‖ ≤ R)
    (outer : 6*R ≤ BDDOHCP.radius C α q r) (floor : Real.exp (-(κ/2)) ≤ (r/(q:ℝ))^2*(2*R)^2)
    (k1 : 1 ≤ κ) (kn : 2*(n:ℝ) ≤ κ) (km : 2*(m:ℝ) ≤ κ)
    (hK : 64 ≤ K) (hm : m ≤ K) (kc : κ ≤ K) (ec : ε ≤ 1/(K:ℝ)^26)
    (hn : 0 < n) (budget : 36*n ≤ K)
    (adv : 1/(K:ℝ) ≤ |BDDDecision.acceptance q n m α A-BDDResponse.null q n m A|) :
    (stageLaw q m K D hr (α/C)).real {ω | R/2 < ‖stage q m K D target R κ ε A ω-freq D z‖} ≤
      (n*(8*n+1):ℕ) * (1/(K:ℝ)^4) := by
  let x := target-freq D z
  let μ := law q m (count K) (repeats K) D hr (α/C) (step K)
  haveI : IsProbabilityMeasure μ := by
    dsimp only [μ,law,BDDEmpirical.probes]
    haveI (i : Queries (count K) × Fin (repeats K)) : IsProbabilityMeasure
        (BDDPublicDecision.sampleLaw q m D (mul_pos (Real.exp_pos (BDDGrid.times (count K) (step K) i.1.2)) hr) (α/C)) := by
      dsimp [BDDPublicDecision.sampleLaw]; infer_instance
    infer_instance
  let threshold := BDDGrid.mesh (count K) (step K) m+2*error (BDDGrid.horizon (count K) (step K)) m κ (tolerance K) ε
  let go := fun ij => closer q (count K) (repeats K) D (probes target R ij) A (step K) threshold
  let bad := fun ij => {ω | (‖probes x R ij false‖ ≤ ‖probes x R ij true‖ ∧ go ij ω = true) ∨
    (1/(K:ℝ) ≤ Real.log (‖probes x R ij false‖/‖probes x R ij true‖) ∧ go ij ω = false)}
  have risk (ij : Index n) : μ.real (bad ij) ≤ 1/(K:ℝ)^4 := by
    have bounds := probe_range hn x rpos cap ij
    have hh := polynomial_direction q n m K A hc ha hr hξ wr he he1 D smooth z (probes x R ij)
      (fun b => (bounds b).2.trans outer) (fun b => lt_of_lt_of_le (by linarith) (bounds b).1)
      (fun b => floor.trans (mul_le_mul_of_nonneg_left (pow_le_pow_left₀ (by positivity) (bounds b).1 2) (sq_nonneg _)))
      k1 kn km hK hm kc ec adv
    have eq : (fun b => freq D z+probes x R ij b) = probes target R ij := by
      funext b; dsimp [probes,x]; abel
    dsimp only at hh
    rw [eq] at hh
    exact hh
  have estimateRisk := union_coordinates μ bad risk
  apply (measureReal_mono (μ:=Measure.pi (fun _ : Index n => μ)) (s₂:={ω | ∃ i, ω i ∈ bad i}) ?_).trans
    (estimateRisk.trans_eq (by simp [Index,Fintype.card_prod]))
  intro ω failure
  by_contra! ok
  have loc := contract hn budget x rpos cap (fun ij => go ij (ω ij)) (fun ij h => ok ⟨ij,h⟩)
  have eq : stage q m K D target R κ ε A ω-freq D z = x-estimate n R (fun ij => go ij (ω ij)) := by
    dsimp only [stage,go,threshold,x]; abel
  exact (not_lt_of_ge (eq ▸ loc)) failure

end
end Frodo.Security.Lattice.BDDLocalization

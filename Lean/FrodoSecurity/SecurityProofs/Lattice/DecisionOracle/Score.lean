import SecurityProofs.Lattice.DecisionOracle.Law

/-! Geometry of an opaque binary decision oracle. The target log-width depends
only on the displacement and is shared by every deterministic response table.
Thus averaging preserves the signed distinguishing gap at that width. -/
namespace Frodo.Security.Lattice.BDDOpaque
open MeasureTheory BDDGrid BDDBasisMetric BDDCovariance
open private BDDCompare.bounded from SecurityProofs.Lattice.Compare
open scoped Classical
noncomputable section

def signal (q n m : ℕ) [NeZero q] (μ : PMF (Input q n m (ZMod q) → Bool)) (α : ℝ) :=
  mean μ (fun f => BDDDecision.acceptance q n m α (accept f))

def baseline (q n m : ℕ) [NeZero q] (μ : PMF (Input q n m (ZMod q) → Bool)) :=
  mean μ (fun f => BDDResponse.null q n m (accept f))

def profile (q n m : ℕ) [NeZero q] (μ : PMF (Input q n m (ZMod q) → Bool)) (r s : ℝ) (v : E n) (t : ℝ) :=
  mean μ (fun f => BDDResponse.oracle q n m (accept f) r s v t)

def trace (q m : ℕ) [NeZero q] (D : E n ≃L[ℝ] E n) {r : ℝ} (hr : 0 < r) (s : ℝ)
    (target : E n) (μ : PMF (Input q n m (ZMod q) → Bool)) (t : ℝ) :=
  mean μ (fun f => BDDCompare.trace q m D hr s target (accept f) t)

theorem geometry (q n m : ℕ) [NeZero q] (μ : PMF (Input q n m (ZMod q) → Bool))
    {C α r Δ : ℝ} (hc : 1<C) (ha : 0<α) (hr : 0<r) (x : E n) (hx : 0<‖x‖)
    (near : ‖x‖ ≤ BDDOHCP.radius C α q r) (adv : Δ ≤ |signal q n m μ α-baseline q n m μ|) :
    (∃ t : ℝ, 0 ≤ t ∧ Δ ≤ |profile q n m μ r (α/C) x t-baseline q n m μ|) ∧
    ∀ t u : ℝ, |profile q n m μ r (α/C) x t-profile q n m μ r (α/C) x u| ≤ m*|t-u| := by
  have hq : (0:ℝ)<q := by exact_mod_cast Nat.pos_of_ne_zero (NeZero.ne q)
  obtain ⟨ht,reach⟩ := BDDOHCP.target_scale hc hq hr x hx near
  constructor
  · refine ⟨_,ht,?_⟩
    suffices eq : BDDResponse.width q r (α/C) x (Real.log (BDDOHCP.radius C α q r/‖x‖))=α by
      simpa only [profile,signal,BDDResponse.oracle,eq] using adv
    unfold BDDResponse.width
    rw [reach,Real.sqrt_sq ha.le]
  · intro t u
    apply mean_gap
    intro f
    exact (BDDResponse.conditions q n m (accept f) hc ha hr x hx near le_rfl).2.1 t u

private theorem bounded (q n m : ℕ) [NeZero q] (μ : PMF (Input q n m (ZMod q) → Bool)) (r s : ℝ) (v : E n) (t : ℝ) :
    |profile q n m μ r s v t-baseline q n m μ| ≤ 1 :=
  mean_gap μ 1 _ _ fun f => BDDCompare.bounded q n m (accept f) r s v t

set_option maxHeartbeats 1200000 in
/-- Ordering two candidate displacements by empirical scores. Uniform
frequency error η is relative to the actual public sample experiments,
each of which uses a fresh batch of m DGS vectors. N+1 log scales are used.
The soundness margin is explicit and remains meaningful for equal distances. -/
theorem distance_score (q n m : ℕ) [NeZero q] (μ : PMF (Input q n m (ZMod q) → Bool))
    {C α r ξ ε κ Δ η h : ℝ} (hc : 1 < C) (ha : 0 < α) (hr : 0 < r)
    (hξ : 0 ≤ ξ) (wr : C*(q:ℝ)*ξ ≤ r) (he : 0 ≤ ε) (he1 : ε < 1)
    (D : E n ≃L[ℝ] E n) (smooth : SmoothingAt (lattice D) ξ ε) (z : IVec n)
    (x y : E n) (ynz : 0 < ‖y‖) (order : ‖y‖ ≤ ‖x‖)
    (domain : ‖x‖ ≤ BDDOHCP.radius C α q r) (sig : Real.exp (-(κ/2)) ≤ (r/(q:ℝ))^2*‖y‖^2)
    (k1 : 1 ≤ κ) (_kn : 2*(n:ℝ) ≤ κ) (km : 2*(m:ℝ) ≤ κ)
    (adv : Δ ≤ |signal q n m μ α-baseline q n m μ|)
    (N : ℕ) (hh : 0 < h) (far near : Fin (N+1) → ℝ)
    (obsFar : ∀ i, |far i-trace q m D hr (α/C) (freq D z+x) μ (times N h i)| ≤ η)
    (obsNear : ∀ i, |near i-trace q m D hr (α/C) (freq D z+y) μ (times N h i)| ≤ η)
    (resolution : (1+horizon N h)*(2*Real.exp (-horizon N h/κ))+mesh N h m < Δ) :
    let T := horizon N h
    let τ := 2*Real.exp (-T/κ)
    let e := (1+T)*(2*(η+m*(2*ε/(1+ε)))+τ)
    Real.log (‖x‖/‖y‖) * ((Δ - mesh N h m)/(1+T)) ≤
      statistic N h near - statistic N h far + mesh N h m + 2*e := by
  intro T τ e
  let s := Real.log (‖x‖/‖y‖)
  let P := profile q n m μ r (α/C) y
  let X := profile q n m μ r (α/C) x
  let b := baseline q n m μ
  let M := mesh N h m
  let H := peak N h (X ∘ times N h) b
  let J := peak N h (P ∘ times N h) b
  have rad : ∀ t, X t = P (t+s) := by
    intro t
    have same : Real.exp t*dist x 0 = Real.exp (t+s)*dist y 0 := by
      rw [dist_zero_right,dist_zero_right,Real.exp_add,Real.exp_log (div_pos (ynz.trans_le order) ynz)]
      field_simp
    apply congrArg (mean μ)
    funext f
    have eq := BDDResponse.radial q n m (accept f) r (α/C) t (t+s) (0 : E n) (-x) (-y) (by simpa using same)
    simpa only [sub_neg_eq_add,zero_add] using eq
  have ss : 0 ≤ s := Real.log_nonneg ((one_le_div ynz).mpr order)
  have tp : 0 ≤ T := mul_nonneg (Nat.cast_nonneg N) hh.le
  have mt : 0 ≤ M := by dsimp [M,mesh,horizon]; positivity
  have τp : 0 ≤ τ := by dsimp [τ]; positivity
  have trunc : τ ≤ (1+T)*τ := by nlinarith only [mul_nonneg tp τp]
  have hy := geometry q n m μ hc ha hr y ynz (order.trans domain) adv
  have hx := geometry q n m μ hc ha hr x (ynz.trans_le order) domain adv
  have decay (v : E n) (hw : Real.exp (-(κ/2)) ≤ (r/(q:ℝ))^2*‖v‖^2) (u : ℝ) (hu : T ≤ u) :
      |profile q n m μ r (α/C) v u-b| ≤ τ :=
    (mean_gap μ _ _ _ fun f => BDDResponse.exponential_decay_at q n m (accept f) r (α/C) (div_pos ha (zero_lt_one.trans hc))
      v (κ/2) hw κ k1 (by linarith) km u (tp.trans hu)).trans
      (mul_le_mul_of_nonneg_left (Real.exp_le_exp.mpr (div_le_div_of_nonneg_right (neg_le_neg hu)
        (zero_le_one.trans k1))) (by norm_num))
  have sx := sig.trans (mul_le_mul_of_nonneg_left (pow_le_pow_left₀ (norm_nonneg _) order 2) (sq_nonneg _))
  obtain ⟨u,hu,signal⟩ := hx.1
  have cu : u ≤ T := by
    by_contra! outside
    have small := decay x sx u outside.le
    change Δ ≤ |X u-b| at signal
    change |X u-b| ≤ τ at small
    change (1+T)*τ+M < Δ at resolution
    linarith
  have mesh_at := off_grid hh hu cu X (bounded ..) hx.2 (Nat.cast_nonneg m)
  have Hmin : Δ-M ≤ H := by
    change (1+u)*|X u-b| ≤ H+M at mesh_at
    change Δ ≤ |X u-b| at signal
    nlinarith only [mesh_at,signal,mul_nonneg hu (abs_nonneg (X u-b))]
  have Hrad : peak N h (fun i => P (times N h i+s)) b = H := by
    exact congrArg (fun f => peak N h f b) (funext fun i : Fin (N+1) => (rad (times N h i)).symm)
  have K := shifted hh ss (Nat.cast_nonneg m) P (fun u => bounded q n m μ r (α/C) y u) hy.2 (fun u hu => decay y sig u hu.le)
  rw [Hrad] at K
  have K' : H + s*(H/(1+T)) ≤ J+M := K.resolve_left (by
    change (1+T)*τ+M < Δ at resolution
    linarith)
  have S (v : E n) (ok : ‖v‖ ≤ BDDOHCP.radius C α q r)
      (hw : Real.exp (-(κ/2)) ≤ (r/(q:ℝ))^2*‖v‖^2) (a : Fin (N+1) → ℝ)
      (obs : ∀ i, |a i-trace q m D hr (α/C) (freq D z+v) μ (times N h i)| ≤ η) :
      |statistic N h a - peak N h (profile q n m μ r (α/C) v ∘ times N h) b| ≤ e := by
    apply BDDGrid.observed hh.le _ _ _ (decay v hw T le_rfl)
    intro i
    have ct := mean_gap μ _ _ _ fun f => BDDPublicDecision.oracle_approx q hc ha hr hξ wr he he1 D smooth z v ok m (accept f)
      (times N h i) (mul_nonneg (Nat.cast_nonneg _) hh.le)
    exact (abs_sub_le ..).trans (add_le_add (obs i) ct)
  have F := (abs_le.mp (S x domain sx far obsFar)).2
  have Y := (abs_le.mp (S y (order.trans domain) sig near obsNear)).1
  have move := mul_le_mul_of_nonneg_left (div_le_div_of_nonneg_right Hmin (by linarith : 0 ≤ 1+T)) ss
  change statistic N h far-H ≤ e at F
  change -e ≤ statistic N h near-J at Y
  change s*((Δ-M)/(1+T)) ≤ statistic N h near-statistic N h far+M+2*e
  linarith

end
end Frodo.Security.Lattice.BDDOpaque

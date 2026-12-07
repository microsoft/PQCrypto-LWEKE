import SecurityProofs.Lattice.OHCP

/-! The dual quadratic form of the residual ellipsoid. It is the exact
inverse in any direction, including nondiagonal lattice coordinates. -/
namespace Frodo.Security.Lattice.BDDCovariance
open BDDKernel
open scoped InnerProductSpace BigOperators
noncomputable section
variable {V : Type*} [NormedAddCommGroup V] [InnerProductSpace ℝ V]

def precisionOp (r s : ℝ) (v u : V) : V := (r^2)⁻¹ • u + (⟪u,v⟫_ℝ / s^2) • v

def inverseOp (r s : ℝ) (v u : V) : V :=
  r^2 • u - (r^4*⟪u,v⟫_ℝ / variance r s v) • v

theorem precision_form (r s : ℝ) (v u : V) : ⟪precisionOp r s v u,u⟫_ℝ = precision r s v u := by
  simp only [precisionOp,precision,inner_add_left,real_inner_smul_left,real_inner_self_eq_norm_sq,
    real_inner_comm v u]
  ring

theorem precision_inverse {r s : ℝ} (hr : 0 < r) (hs : 0 < s) (v u : V) :
    precisionOp r s v (inverseOp r s v u) = u := by
  have hV : 0 < variance r s v := by unfold variance; positivity
  simp only [precisionOp,inverseOp,smul_sub,smul_smul,inner_sub_left,real_inner_smul_left,
    real_inner_self_eq_norm_sq,inv_mul_cancel₀ (pow_ne_zero 2 hr.ne'),one_smul]
  have scalar : (r^2*⟪u,v⟫_ℝ-r^4*⟪u,v⟫_ℝ/variance r s v*‖v‖^2)/s^2 =
      (r^2)⁻¹ * (r^4*⟪u,v⟫_ℝ/variance r s v) := by
    field_simp [hr.ne',hs.ne',hV.ne']
    unfold variance
    ring
  rw [scalar,sub_add_cancel]

theorem inverse_precision {r s : ℝ} (hr : 0 < r) (hs : 0 < s) (v u : V) :
    inverseOp r s v (precisionOp r s v u) = u := by
  have hV : 0 < variance r s v := by unfold variance; positivity
  simp only [precisionOp,inverseOp,smul_add,smul_smul,inner_add_left,real_inner_smul_left,
    real_inner_self_eq_norm_sq,mul_inv_cancel₀ (pow_ne_zero 2 hr.ne'),one_smul]
  have scalar : r^4*((r^2)⁻¹*⟪u,v⟫_ℝ+⟪u,v⟫_ℝ/s^2*‖v‖^2)/variance r s v =
      r^2*(⟪u,v⟫_ℝ/s^2) := by
    field_simp [hr.ne',hs.ne',hV.ne']
    unfold variance
    ring
  rw [scalar,add_sub_cancel_right]

def dualForm (r s : ℝ) (v u : V) := ⟪inverseOp r s v u,u⟫_ℝ

theorem dual_form_eq (r s : ℝ) (v u : V) :
    dualForm r s v u = r^2*‖u‖^2-r^4*⟪u,v⟫_ℝ^2/variance r s v := by
  simp only [dualForm,inverseOp,inner_sub_left,real_inner_smul_left,real_inner_self_eq_norm_sq,
    real_inner_comm v u]
  ring

theorem lower {r s : ℝ} (hr : 0 < r) (hs : 0 < s) (v u : V) :
    r^2*s^2 / variance r s v * ‖u‖^2 ≤ dualForm r s v u := by
  have hV : 0 < variance r s v := by unfold variance; positivity
  have h : ⟪u,v⟫_ℝ^2 ≤ ‖u‖^2*‖v‖^2 := by
    simpa only [sq_abs,mul_pow] using pow_le_pow_left₀ (abs_nonneg _) (abs_real_inner_le_norm u v) 2
  rw [dual_form_eq]
  calc
    _ = r^2*‖u‖^2 - r^4*(‖u‖^2*‖v‖^2)/variance r s v := by
      field_simp [hV.ne']
      unfold variance
      ring
    _ ≤ _ := sub_le_sub_left (div_le_div_of_nonneg_right
      (mul_le_mul_of_nonneg_left h (by positivity)) hV.le) _

/-- For every allowed DGS width R ≥ r, the dual Gaussian decays at
least as fast as the isotropic width-r/C dual Gaussian in every direction. -/
theorem promised {C α q r R : ℝ} (hc : 1 < C) (ha : 0 < α) (hq : 0 < q) (hr : 0 < r) (hR : r ≤ R)
    (x : V) (near : ‖x‖ ≤ BDDOHCP.radius C α q r) (u : V) :
    (r/C)^2 * ‖u‖^2 ≤ dualForm R (α/C) (q⁻¹ • x) u := by
  let v := q⁻¹ • x
  let s := α/C
  have hC := zero_lt_one.trans hc
  have hs : 0 < s := div_pos ha hC
  have hu := lower (hr.trans_le hR) hs v u
  apply le_trans _ hu
  apply mul_le_mul_of_nonneg_right _ (sq_nonneg _)
  have Vr : 0 < variance r s v := by unfold variance; positivity
  have VR : 0 < variance R s v := by unfold variance; positivity
  have width : variance r s v ≤ α^2 := (promised_widths hc ha hq hr x near).1
  calc
    (r/C)^2 = r^2*s^2/α^2 := by dsimp only [s]; field_simp [hC.ne',ha.ne']
    _ ≤ r^2*s^2/variance r s v := div_le_div_of_nonneg_left (by positivity) Vr width
    _ ≤ R^2*s^2/variance R s v := by
      rw [div_le_div_iff₀ Vr VR]
      unfold variance
      nlinarith only [mul_nonneg (sub_nonneg.mpr (pow_le_pow_left₀ hr.le hR 2)) (pow_nonneg hs.le 4)]

/-- Transfer the smoothing-parameter bound on the isotropic Fourier
tail to the actual dual ellipsoid, with any collection of nonzero frequencies. -/
theorem tail_domination {ι : Type*} {C α q r R : ℝ} (hc : 1 < C) (ha : 0 < α) (hq : 0 < q)
    (hr : 0 < r) (hR : r ≤ R) (x : V) (near : ‖x‖ ≤ BDDOHCP.radius C α q r) (freq : ι → V)
    (summable : Summable (fun k => Real.exp (-Real.pi*((r/C)^2*‖freq k‖^2)))) :
    (∑' k, Real.exp (-Real.pi*dualForm R (α/C) (q⁻¹ • x) (freq k))) ≤
      ∑' k, Real.exp (-Real.pi*((r/C)^2*‖freq k‖^2)) := by
  have point (k : ι) := Real.exp_le_exp.mpr (mul_le_mul_of_nonpos_left
    (promised hc ha hq hr hR x near (freq k)) (neg_nonpos.mpr Real.pi_pos.le))
  exact (summable.of_nonneg_of_le (fun _ => (Real.exp_pos _).le) point).tsum_le_tsum point summable

/-- The defining dual mass bound for an ε-smoothing width. The set L
contains the primal lattice points, i.e. the dual of the DGS lattice L*. -/
def SmoothingAt (L : Set V) (η ε : ℝ) : Prop :=
  let weight := fun k : {y : V // y ∈ L ∧ y ≠ 0} => Real.exp (-Real.pi*(η^2*‖k.val‖^2))
  Summable weight ∧ ∑' k, weight k ≤ ε

/-- The cosets of qL* have dual frequencies k/q for k in L. Starting at
any certified smoothing width η for L*, the paper's r ≥ Cqη controls the
entire residual Fourier tail for every increased DGS width and allowed target. -/
theorem smoothed_coset {C α q r R η ε : ℝ} (hc : 1 < C) (ha : 0 < α) (hq : 0 < q)
    (hr : 0 < r) (hR : r ≤ R) (hη : 0 ≤ η) (width : C*q*η ≤ r) (L : Set V)
    (smooth : SmoothingAt L η ε) (x : V) (near : ‖x‖ ≤ BDDOHCP.radius C α q r) :
    let weight := fun k : {y : V // y ∈ L ∧ y ≠ 0} =>
      Real.exp (-Real.pi * dualForm R (α/C) (q⁻¹ • x) (q⁻¹ • k.val))
    Summable weight ∧ ∑' k, weight k ≤ ε := by
  have hC := zero_lt_one.trans hc
  have e : η ≤ r/(C*q) := (le_div_iff₀ (mul_pos hC hq)).mpr (by simpa [mul_comm,mul_left_comm] using width)
  have scaled (u : V) : η^2*‖u‖^2 ≤ (r/C)^2*‖q⁻¹ • u‖^2 := by
    calc
      _ ≤ (r/(C*q))^2*‖u‖^2 := mul_le_mul_of_nonneg_right (pow_le_pow_left₀ hη e 2) (sq_nonneg _)
      _ = _ := by simp only [norm_smul,Real.norm_eq_abs,abs_inv,abs_of_pos hq,div_eq_mul_inv,mul_inv_rev]; ring
  have point (k : {y : V // y ∈ L ∧ y ≠ 0}) := Real.exp_le_exp.mpr (mul_le_mul_of_nonpos_left
    ((scaled k.val).trans (promised hc ha hq hr hR x near (q⁻¹ • k.val))) (neg_nonpos.mpr Real.pi_pos.le))
  have sum := smooth.1.of_nonneg_of_le (fun _ => (Real.exp_pos _).le) point
  exact ⟨sum,(sum.tsum_le_tsum point smooth.1).trans smooth.2⟩

end
end Frodo.Security.Lattice.BDDCovariance

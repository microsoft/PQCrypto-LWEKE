import SecurityProofs.Lattice.Kernel

/-! The hidden-center scale parameter in PRS17 Lemma 5.4. The extra
one-dimensional Gaussian keeps its width α/C while new dual samples use
width exp(t)r. These facts concern the geometry of the oracle input. -/
namespace Frodo.Security.Lattice.BDDOHCP
open BDDKernel
noncomputable section
variable {V : Type*} [NormedAddCommGroup V] [InnerProductSpace ℝ V]

def radius (C α q r : ℝ) := Real.sqrt (1 - 1/C^2) * α*q/r

/-- The squared error width depends on the query center only through its
distance to the hidden center. This is the radial law in the OHCP reduction. -/
theorem radial {q : ℝ} (hq : 0 < q) (r s t : ℝ) (x z : V) :
    variance (Real.exp t*r) s (q⁻¹ • (x-z)) =
      s^2 + (r/q)^2 * (Real.exp t * dist x z)^2 := by
  simp only [variance,norm_smul,Real.norm_eq_abs,abs_inv,abs_of_pos hq,dist_eq_norm]
  ring

/-- As the queried dual Gaussian width grows above r, the narrowest axis
of the residual ellipsoid cannot shrink. This holds even after the effective
output width has passed α, as required for the large-t part of the oracle. -/
theorem admissible_queries {C α q r : ℝ} (hc : 1 < C) (ha : 0 < α) (hq : 0 < q)
    (hr : 0 < r) (x z : V) (near : dist x z ≤ radius C α q r) {t : ℝ} (ht : 0 ≤ t) :
    r ≤ Real.exp t*r ∧ ∀ w : V,
      precision (Real.exp t*r) (α/C) (q⁻¹ • (x-z)) w ≤ ‖w‖^2/(r/C)^2 := by
  have increase : r ≤ Real.exp t*r := by
    simpa using mul_le_mul_of_nonneg_right (Real.one_le_exp ht) hr.le
  refine ⟨increase,fun w => ?_⟩
  have geometrical := (promised_widths hc ha hq hr (x-z) (by simpa [dist_eq_norm,radius] using near)).2 w
  apply le_trans _ geometrical
  exact add_le_add_left (div_le_div_of_nonneg_left (sq_nonneg _) (sq_pos_of_pos hr)
    (pow_le_pow_left₀ hr.le increase 2)) _

/-- A nonzero hidden displacement within the BDD promise has a nonnegative
query scale that exactly attains the LWE oracle's target width α. -/
theorem target_scale {C α q r : ℝ} (hc : 1 < C) (hq : 0 < q)
    (hr : 0 < r) (x : V) (hx : 0 < ‖x‖) (near : ‖x‖ ≤ radius C α q r) :
    let t := Real.log (radius C α q r / ‖x‖)
    0 ≤ t ∧ variance (Real.exp t*r) (α/C) (q⁻¹ • x) = α^2 := by
  have ratio : 1 ≤ radius C α q r / ‖x‖ := (one_le_div hx).mpr near
  refine ⟨Real.log_nonneg ratio,?_⟩
  rw [Real.exp_log (zero_lt_one.trans_le ratio)]
  have eq : (radius C α q r / ‖x‖ * r / q) * ‖x‖ = Real.sqrt (1-1/C^2)*α := by
    unfold radius
    field_simp [hx.ne',hr.ne',hq.ne']
  have norm : ‖q⁻¹ • x‖ = q⁻¹*‖x‖ := by simp [norm_smul,Real.norm_eq_abs,abs_of_pos hq]
  have identity := effective_radius_sq C α hc.le
  calc
    variance _ _ _ = (α/C)^2 + ((radius C α q r / ‖x‖ * r / q) * ‖x‖)^2 := by
      simp only [variance,norm]
      ring
    _ = α^2 := by rw [eq,add_comm]; exact identity

omit [InnerProductSpace ℝ V] in
/-- A logarithmic change of scale by u can enlarge the standard deviation
by at most exp(u). The statement works at the center as well. -/
theorem scale_ratio (r s t : ℝ) {u : ℝ} (hu : 0 ≤ u) (v : V) :
    variance (Real.exp t*r) s v ≤ variance (Real.exp (t+u)*r) s v ∧
    variance (Real.exp (t+u)*r) s v ≤ Real.exp u^2 * variance (Real.exp t*r) s v := by
  have exp1 : 1 ≤ (Real.exp u)^2 := one_le_pow₀ (Real.one_le_exp hu)
  rw [Real.exp_add]
  unfold variance
  constructor
  · nlinarith only [mul_nonneg (sub_nonneg.mpr exp1)
      (mul_nonneg (sq_nonneg (Real.exp t*r)) (sq_nonneg ‖v‖))]
  · nlinarith only [mul_nonneg (sub_nonneg.mpr exp1) (sq_nonneg s)]

end
end Frodo.Security.Lattice.BDDOHCP

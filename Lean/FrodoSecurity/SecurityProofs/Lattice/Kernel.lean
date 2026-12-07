import SecurityProofs.Lattice.Definitions
import Mathlib.Analysis.InnerProductSpace.Basic

/-! Gaussian weights in the BDD sample transformation. On each fixed
residue row, completing the square separates the one-dimensional target
density from a translated lattice sum. The smoothing estimate is then a
question about the mass of this remaining ellipsoidal Gaussian. -/
namespace Frodo.Security.Lattice.BDDKernel
open scoped InnerProductSpace
noncomputable section
variable {E : Type*} [NormedAddCommGroup E] [InnerProductSpace ℝ E]

/-- Here v is the BDD displacement divided by q, r the dual sample width,
and s the extra one-dimensional Gaussian width. -/
def variance (r s : ℝ) (v : E) : ℝ := s^2 + r^2 * ‖v‖^2
def precision (r s : ℝ) (v w : E) : ℝ := ‖w‖^2/r^2 + ⟪w,v⟫_ℝ^2/s^2
def center (r s z : ℝ) (v : E) : E := (z*r^2/variance r s v) • v

/-- The equality is pointwise in the sampled dual vector w and the real
output z. It consequently also applies after restricting w to any coset. -/
theorem complete_square {r s : ℝ} (hr : 0 < r) (hs : 0 < s) (z : ℝ) (v w : E) :
    ‖w‖^2/r^2 + (z-⟪w,v⟫_ℝ)^2/s^2 =
      z^2/variance r s v + precision r s v (w-center r s z v) := by
  have hV : 0 < s^2+r^2*‖v‖^2 := by positivity
  simp only [precision,center,variance,norm_sub_sq_real,real_inner_smul_right,inner_sub_left,
    real_inner_smul_left,real_inner_self_eq_norm_sq,norm_smul,Real.norm_eq_abs,mul_pow, sq_abs]
  field_simp [ne_of_gt hr,ne_of_gt hs,hV.ne']
  ring

/-- The BDD transform's unnormalized output is a Gaussian in z times a
shifted ellipsoidal mass. This includes infinite cosets if both sides are
read as nonnegative summands before summing. -/
theorem gaussian_kernel {r s : ℝ} (hr : 0 < r) (hs : 0 < s) (z : ℝ) (v w : E) :
    Real.exp (-Real.pi * (‖w‖^2/r^2)) * Real.exp (-Real.pi * ((z-⟪w,v⟫_ℝ)^2/s^2)) =
      Real.exp (-Real.pi * (z^2/variance r s v)) *
      Real.exp (-Real.pi * precision r s v (w-center r s z v)) := by
  rw [←Real.exp_add,←Real.exp_add,←mul_add,←mul_add,complete_square hr hs z v w]

/-- Factor the output mass for any family of dual lattice vectors, for example
the coset that produces a given first LWE component. Infinite sums here
take values in the extended nonnegative reals. -/
theorem projected_mass {ι : Type*} {r s : ℝ} (hr : 0 < r) (hs : 0 < s) (z : ℝ)
    (v : E) (w : ι → E) :
    (∑' i, ENNReal.ofReal (Real.exp (-Real.pi * (‖w i‖^2/r^2)) *
      Real.exp (-Real.pi * ((z-⟪w i,v⟫_ℝ)^2/s^2)))) =
      ENNReal.ofReal (Real.exp (-Real.pi * (z^2/variance r s v))) *
      ∑' i, ENNReal.ofReal (Real.exp (-Real.pi * precision r s v (w i-center r s z v))) := by
  simp only [gaussian_kernel hr hs, ENNReal.ofReal_mul (Real.exp_pos _).le, ENNReal.tsum_mul_left]

theorem precision_le {r s : ℝ} (hr : 0 < r) (hs : 0 < s) (v w : E) :
    precision r s v w ≤ variance r s v * ‖w‖^2 / (r^2*s^2) := by
  have inner_bd : ⟪w,v⟫_ℝ^2 ≤ ‖w‖^2*‖v‖^2 := by
    simpa only [sq_abs,mul_pow] using pow_le_pow_left₀ (abs_nonneg _) (abs_real_inner_le_norm w v) 2
  calc
    _ ≤ ‖w‖^2/r^2 + (‖w‖^2*‖v‖^2)/s^2 :=
      add_le_add_right (div_le_div_of_nonneg_right inner_bd (sq_nonneg s)) _
    _ = _ := by unfold variance; field_simp [hr.ne',hs.ne']

/-- At the radius printed in Frodo Remark 4, the effective width is at
most α and the residual ellipsoid is no narrower than r/C. -/
theorem promised_widths {C α q r : ℝ} (hc : 1 < C) (ha : 0 < α) (hq : 0 < q) (hr : 0 < r) (x : E)
    (near : ‖x‖ ≤ Real.sqrt (1-1/C^2)*α*q/r) :
    let v := q⁻¹ • x
    variance r (α/C) v ≤ α^2 ∧ ∀ w : E, precision r (α/C) v w ≤ ‖w‖^2/(r/C)^2 := by
  let v := q⁻¹ • x
  have hC : 0 < C := lt_trans zero_lt_one hc
  have hs : 0 < α/C := div_pos ha hC
  have hv : ‖v‖ = q⁻¹*‖x‖ := by simp [v,norm_smul,Real.norm_eq_abs,abs_of_pos (inv_pos.mpr hq), hq.le]
  have hdist : r*‖v‖ ≤ Real.sqrt (1-1/C^2)*α := by
    rw [hv]
    have m := (le_div_iff₀ hr).mp near
    calc
      _ = ‖x‖*r/q := by ring
      _ ≤ _ := (div_le_iff₀ hq).mpr m
  have sqdist := pow_le_pow_left₀ (mul_nonneg hr.le (norm_nonneg _)) hdist 2
  have width : variance r (α/C) v ≤ α^2 := by
    have split := effective_radius_sq C α hc.le
    simp only [mul_pow] at sqdist split
    unfold variance
    linarith only [sqdist,split]
  refine ⟨width,fun w => ?_⟩
  apply (precision_le hr hs v w).trans
  calc
    _ ≤ (α^2 * ‖w‖^2) / (r^2 * (α/C)^2) :=
      div_le_div_of_nonneg_right (mul_le_mul_of_nonneg_right width (sq_nonneg _)) (by positivity)
    _ = _ := by field_simp [hC.ne',ha.ne',hr.ne']

end
end Frodo.Security.Lattice.BDDKernel

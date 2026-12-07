import SecurityProofs.Lattice.Kernel
import SecurityProofs.Lattice.Lipschitz

/-! Factor a discrete Gaussian residue fiber, including its normalizer and
the one-dimensional Gaussian density of the added noise. -/
namespace Frodo.Security.Lattice.BDDRowFactor
open scoped ENNReal InnerProductSpace
open BDDKernel
noncomputable section
variable {E Z : Type*} [NormedAddCommGroup E] [InnerProductSpace ℝ E]

private theorem factor {R s : ℝ} (hR : 0 < R) (hs : 0 < s) (y : ℝ) (v w : E) :
    let σ := Real.sqrt (variance R s v)
    Real.exp (-Real.pi*(‖w‖^2/R^2))*BDDLipschitz.pdf s (y-⟪w,v⟫_ℝ) =
      BDDLipschitz.pdf σ y * (σ/s) * Real.exp (-Real.pi*precision R s v (w-center R s y v)) := by
  let σ := Real.sqrt (variance R s v)
  have hV : 0 < variance R s v := by unfold variance; positivity
  have hσ : 0 < σ := Real.sqrt_pos.mpr hV
  have sq : σ^2 = variance R s v := Real.sq_sqrt hV.le
  dsimp only
  change _ = BDDLipschitz.pdf σ y * (σ/s) * _
  unfold BDDLipschitz.pdf
  rw [sq, mul_div_assoc (-Real.pi) (y^2), mul_div_assoc (-Real.pi)]
  have ker := gaussian_kernel hR hs y v w
  calc
    _ = s⁻¹ * (Real.exp (-Real.pi*(‖w‖^2/R^2)) *
      Real.exp (-Real.pi*((y-⟪w,v⟫_ℝ)^2/s^2))) := by ring
    _ = _ := by rw [ker]; field_simp [hσ.ne',hs.ne']

/-- A common scale and the ideal projected output density factor out of
the measure-valued sum over any fiber, including an infinite one. -/
theorem row_factor {R s : ℝ} (hR : 0 < R) (hs : 0 < s) (y : ℝ) (v : E)
    (w : Z → E) (Znorm : ℝ≥0∞) :
    let σ := Real.sqrt (variance R s v)
    (∑' z, (ENNReal.ofReal (Real.exp (-Real.pi*(‖w z‖^2/R^2))) * Znorm⁻¹) *
      ENNReal.ofReal (BDDLipschitz.pdf s (y-⟪w z,v⟫_ℝ))) =
      ENNReal.ofReal (BDDLipschitz.pdf σ y) * (ENNReal.ofReal (σ/s)*Znorm⁻¹) *
        ∑' z, ENNReal.ofReal (Real.exp (-Real.pi*precision R s v (w z-center R s y v))) := by
  intro σ
  have hσ : 0 < σ := Real.sqrt_pos.mpr (by unfold variance; positivity)
  have hp : 0 ≤ BDDLipschitz.pdf σ y := by unfold BDDLipschitz.pdf; positivity
  rw [←ENNReal.tsum_mul_left]
  apply tsum_congr
  intro z
  have h := congrArg ENNReal.ofReal (factor hR hs y v (w z))
  change ENNReal.ofReal (_*_) = ENNReal.ofReal (BDDLipschitz.pdf σ y * (σ/s)*_) at h
  rw [ENNReal.ofReal_mul (Real.exp_pos _).le,
    ENNReal.ofReal_mul (mul_nonneg hp (div_nonneg hσ.le hs.le)),ENNReal.ofReal_mul hp] at h
  calc
    _ = (ENNReal.ofReal (Real.exp (-Real.pi*(‖w z‖^2/R^2))) *
      ENNReal.ofReal (BDDLipschitz.pdf s (y-⟪w z,v⟫_ℝ))) * Znorm⁻¹ := by ac_rfl
    _ = _ := by rw [h]; ac_rfl

end
end Frodo.Security.Lattice.BDDRowFactor

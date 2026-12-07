import SecurityProofs.Classical.Figure5.CoeffRecovery
import SecurityProofs.Figure5.MixtureSecurity
import Mathlib.Analysis.Convex.Jensen
import Mathlib.Analysis.Convex.SpecificFunctions.Pow

/-! Averaging the Rényi transfer over independent public setups can only
decrease its value at the mean success probability. -/
namespace Frodo.Security.Figure5FreshJensen
open Figure5MixtureSecurity (mean)
open Figure5CoeffRecovery (transfer)
open Frodo.KEM (Profile)
noncomputable section

private theorem exponent (p : Profile) :
    0 ≤ 1-1/NoiseOWGaussian.order p ∧ 1-1/NoiseOWGaussian.order p ≤ 1 := by
  have h := NoiseOWGaussian.order_gt_one p
  have hp : 0 < NoiseOWGaussian.order p := lt_trans zero_lt_one h
  exact ⟨sub_nonneg.mpr ((div_le_one hp).mpr h.le),sub_le_self _ (div_nonneg zero_le_one hp.le)⟩

theorem transfer_mono (p : Profile) (k e : ℕ) {x y : ℝ} (hx : 0 ≤ x) (h : x ≤ y) :
    transfer p k e x ≤ transfer p k e y := by
  exact Real.rpow_le_rpow (mul_nonneg hx (Real.exp_pos _).le)
    (mul_le_mul_of_nonneg_right h (Real.exp_pos _).le) (exponent p).1

/-- Jensen's inequality for this profile's change of law, valid for all
nonnegative inputs and every finite setup distribution. -/
theorem mean_transfer (p : Profile) (k e : ℕ) {T : Type} [Fintype T]
    (μ : PMF T) (v : T → ℝ) (hv : ∀ t, 0 ≤ v t) :
    mean μ (fun t => transfer p k e (v t)) ≤ transfer p k e (mean μ v) := by
  let w := fun t : T => (μ t).toReal
  have hw : ∑ t, w t = 1 := by
    simpa only [w,AdaptiveNoise.mass,tsum_fintype] using (AdaptiveNoise.mass_sum μ).tsum_eq
  let C := Real.exp (((k*(16*p.n) + e*(16*p.n+64) : ℕ) : ℝ) *
    Renyi.fullDivergence (AdaptiveNoise.mass (AdaptiveNoise.signedLaw p))
      (AdaptiveNoise.mass (NoiseOWGaussian.law (NoiseOWGaussian.scale p))) (NoiseOWGaussian.order p))
  have h := (Real.concaveOn_rpow (exponent p).1 (exponent p).2).le_map_sum
    (t:=Finset.univ) (w:=w) (p:=fun t => v t * C) (fun _ _ => ENNReal.toReal_nonneg) hw
    (fun t _ => mul_nonneg (hv t) (Real.exp_pos _).le)
  change (∑ t, w t * ((v t * C) ^ (1-1/NoiseOWGaussian.order p))) ≤
    ((∑ t, w t * v t) * C) ^ (1-1/NoiseOWGaussian.order p)
  simpa only [smul_eq_mul,Finset.sum_mul,mul_assoc] using h

end
end Frodo.Security.Figure5FreshJensen

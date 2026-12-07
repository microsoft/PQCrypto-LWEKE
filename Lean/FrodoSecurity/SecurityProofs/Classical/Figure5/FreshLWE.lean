import SecurityProofs.Classical.Figure5.FreshCCA
import SecurityProofs.Classical.Figure5.FreshMatrixBound

/-! Compose the Figure 5 CCA bound with the decision experiments on the
fresh Gaussian FrodoPKE. A fixed public generator can be kept in the
decision experiments, or compared to an independent uniform matrix. -/
namespace Frodo.Security.Figure5FreshLWE
open Frodo Ietf OracleComp USimulation Figure5Profile AdaptiveNoise
open Figure5CoeffSim (rowCost gCost fCost dCost)
open Figure5CoeffRecovery (transfer)
open Figure5Expansion (table4 seedMass exceptionBits)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section

/-- CCA upper bound as a function of an ordinary PKE security estimate.
K and E include all the tester's reads; the honest challenge costs one
extra row of each type in the change of law. -/
def bound (p : Profile) (N g f d K E : ℕ) (ε : ℝ) : ℝ :=
  (N:ℝ)*(transfer p (1+K) (1+E) (min 1
      (ε + (g:ℝ)/(2:ℝ)^(8*p.secBytes) + ((K:ℝ)+E)/(2:ℝ)^(8*p.seedSEBytes))) +
      searchCorrection p g f d (table4 p) (seedMass p)) +
    (if d=0 then 0 else 1/(2:ℝ)^exceptionBits p)

theorem bound_mono (p : Profile) (N g f d K E : ℕ) {a b : ℝ} (nn : 0 ≤ a) (h : a ≤ b) :
    bound p N g f d K E a ≤ bound p N g f d K E b := by
  unfold bound
  apply add_le_add_left
  apply mul_le_mul_of_nonneg_left _ (Nat.cast_nonneg _)
  apply add_le_add_left
  exact Figure5FreshJensen.transfer_mono p _ _ (le_min zero_le_one (by positivity))
    (min_le_min_left _ (add_le_add_left (add_le_add_left h _) _))

/-- Insert an upper bound for the particular tester constructed by the
user-and-slot reduction. The same tester occurs in both decision problems. -/
theorem of_base_bound (p : Profile) (base : Primitives) (u c : ℕ) [NeZero u] [NeZero c]
    (A : Figure5CoeffHybrid.Att p u) (qG qF d qK qE : ℕ) (hg : ∀ pub, Within gCost (A pub) qG)
    (hf : ∀ pub, Within fCost (A pub) qF) (hd : ∀ pub, Within dCost (A pub) d)
    (hk : ∀ pub, Within (rowCost 1 0) (A pub) qK) (he : ∀ pub, Within (rowCost 0 1) (A pub) qE)
    (ok : Figure5CoeffMultiCCA.game p base u c A none = 0) (ε : ℝ)
    (hpke : Figure5FreshPKE.advantage p base (NoiseOWGaussian.law (NoiseOWGaussian.scale p))
      (qG+(u*c-1)+d) (Figure5CoeffMultiCCA.list p base u c A) ≤ ε) :
    let N := u*c
    let g := qG+(N-1)+d
    Figure5MixtureSecurity.advantage (Figure5CoeffMultiCCA.game p base u c A) ok ≤
      bound p N g (qF+(N-1)+2*d) d (qK+(u-1)) (qE+(N-1)+d+d*g) ε :=
  (Figure5FreshCCA.fresh_multi p base u c A qG qF d qK qE hg hf hd hk he ok).trans
    (bound_mono p _ _ _ _ _ _ (abs_nonneg _) hpke)


/-- End-to-end Figure 5 CCA security in terms of two decision experiments.
The first estimate retains the published seed and its actual generator.
The ordinary uniform-matrix estimate charges the matrix replacement
experiment on this specific tester. -/
theorem multi (p : Profile) (base : Primitives) (u c : ℕ) [NeZero u] [NeZero c]
    (A : Figure5CoeffHybrid.Att p u) (qG qF d qK qE : ℕ) (hg : ∀ pub, Within gCost (A pub) qG)
    (hf : ∀ pub, Within fCost (A pub) qF) (hd : ∀ pub, Within dCost (A pub) d)
    (hk : ∀ pub, Within (rowCost 1 0) (A pub) qK) (he : ∀ pub, Within (rowCost 0 1) (A pub) qE)
    (ok : Figure5CoeffMultiCCA.game p base u c A none = 0) :
    let N := u*c
    let g := qG+(N-1)+d
    let μ := NoiseOWGaussian.law (NoiseOWGaussian.scale p)
    let B := Figure5CoeffMultiCCA.list p base u c A
    let ε := min (Figure5FreshMatrix.seededLweBound p base μ g B) (Figure5FreshMatrix.uniformLweBound p base μ g B)
    Figure5MixtureSecurity.advantage (Figure5CoeffMultiCCA.game p base u c A) ok ≤
      bound p N g (qF+(N-1)+2*d) d (qK+(u-1)) (qE+(N-1)+d+d*g) ε :=
  of_base_bound p base u c A qG qF d qK qE hg hf hd hk he ok _ (le_min
    (Figure5FreshMatrix.fresh_to_seeded_lwe p base _ _ _)
    (Figure5FreshMatrix.fresh_to_uniform_lwe p base _ _ _))

end
end Frodo.Security.Figure5FreshLWE

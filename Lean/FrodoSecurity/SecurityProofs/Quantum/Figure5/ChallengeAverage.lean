import SecurityProofs.Quantum.Figure5.MeasuredChallengeCPA
import SecurityProofs.Quantum.Figure5.Eq5

/-! Average conditional PKE bounds over the shared public noise expansion
and the independent implicit-rejection key. -/
namespace Frodo.Security.Figure5MeasuredCCA.ChallengeCPA
open Frodo Figure5Profile Figure5QuantumCPA Figure5MixtureSecurity SHAKEMatrix Figure5Expansion
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option maxRecDepth 6500
set_option maxHeartbeats 300000
variable {p : Profile} {Z : Type} [Fintype Z] [LinearOrder (Derive p)]
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub

theorem mean_gap_cpa {I : Type} [Fintype I] (μ : PMF I) (b : QROM.Budget) (r s a : I → ℝ)
    (ha : ∀ i, 0 ≤ a i) (each : ∀ i, |r i-s i| ≤ QROM.cpaBound b (a i)) :
    |mean μ r-mean μ s| ≤ QROM.cpaBound b (mean μ a) := by
  apply ((QuantumPuncture.mean_abs_diff μ r s).trans (mean_mono μ fun i _ => each i)).trans
  unfold QROM.cpaBound
  rw [mean_add,mean_add,const_mean,const_mean,mean_scale]
  gcongr
  have h := mean_sqrt μ (fun i => (b.depth:ℝ)*a i) (fun i => mul_nonneg (Nat.cast_nonneg _) (ha i))
  rwa [mean_scale] at h

/-- Lift a conditional challenge-first simulation-to-PKE estimate to the
normalized, serialized source game. -/
theorem source_bound (base : Ietf.Primitives) (initial : Pub p → QuantumPuncture.State Z) (unit : ∀ pk, ‖initial pk‖=1)
    (tail : Tail p Z) (w : Z) (b : QROM.Budget) (cap : boundedStrategy (strategy initial unit tail) b)
    (spread : b.gamma ≤ 8*p.seedSEBytes) (delta : table4 p ≤ b.delta)
    (a : Table p → Field p → ℝ) (ha : ∀ T fb, 0 ≤ a T fb)
    (condition : ∀ T fb, let pr := primitives p base T
      let game := Figure5ExtractGame.game pr (seededKeys p pr) (experiment pr fb initial unit tail w)
      |Hybrid.win (game true) - Hybrid.win (game false)| ≤ QROM.cpaBound b (a T fb)) :
    let src := sourceGame base (strategy initial unit tail)
    |src true-src false| ≤ QROM.theorem2Bound b (mean (tableLaw p) (fun T => mean (flat (Field p)) (a T))) := by
  intro src
  apply (cca_eq5 base (strategy initial unit tail) b cap w spread delta).trans
  unfold QROM.theorem2Bound
  rw [add_right_comm (QROM.cpaBound b (mean (tableLaw p) (fun T => mean (flat (Field p)) (a T))))]
  apply add_le_add_left
  apply add_le_add_left
  rw [simulated_game,simulated_game]
  apply mean_gap_cpa
  · intro T
    exact (show 0=mean (flat (Field p)) (fun _ => 0) from (const_mean ..).symm).le.trans
      (mean_mono _ (fun fb _ => ha T fb))
  · intro T
    exact mean_gap_cpa _ b _ _ _ (ha T) (condition T)

end
end Frodo.Security.Figure5MeasuredCCA.ChallengeCPA

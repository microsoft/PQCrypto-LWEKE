import SecurityProofs.Quantum.Figure5.ExpansionTransfer.SharedTransfer
import SecurityProofs.Quantum.Figure5.ExpansionTransfer.SeededTester

/-! Compose the actual unconditioned expansion transfer with the fixed-Gen
rectangular labels game. Only published data enter the exact extracted test. -/
namespace Frodo.Security.Figure5SharedExpansion
open Frodo Figure5Profile Figure5QuantumCPA Figure5Expansion Figure5MixtureSecurity
open Figure5SharedRows (rowLaw)
open Figure5SharedRows.Seeded (event truePublic trueBody)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option maxRecDepth 6500
set_option maxHeartbeats 800000
open private Figure5QuantumCPA.atom_bind from SecurityProofs.Quantum.Figure5.QuantumRecovery
open private Figure5SharedExpansion.Reference.eval_mem from SecurityProofs.Quantum.Figure5.ExpansionTransfer.SharedTransfer

variable {p : Profile} [LinearOrder (Derive p)] {Z : Type} [Fintype Z] {u c a d : ℕ}
abbrev PublicView (p : Profile) (u c : ℕ) := (Fin u → Pub p) × (Fin c → Body p)

def seededKernel (R : Reference p Z (PublicView p u c) a d) (base : Ietf.Primitives)
    (pk : Fin u → Pub p) (ct : Fin c → Body p) : PMF Bool :=
  (tableLaw p).bind fun T =>
    let v := R.eval base T (pk,ct)
    PMF.bernoulliENNReal (ENNReal.ofReal v) (by
      rw [←ENNReal.ofReal_one]
      exact ENNReal.ofReal_le_ofReal (Figure5SharedExpansion.Reference.eval_mem R base T (pk,ct)).2)

private theorem seededKernel_true (R : Reference p Z (PublicView p u c) a d) (base : Ietf.Primitives)
    (pk : Fin u → Pub p) (ct : Fin c → Body p) :
    Hybrid.win (seededKernel R base pk ct) = mean (tableLaw p) (fun T => R.eval base T (pk,ct)) := by
  rw [Hybrid.win,seededKernel,Figure5QuantumCPA.atom_bind]
  apply congrArg (mean (tableLaw p)); funext T
  simp [PMF.bernoulliENNReal, ENNReal.toReal_ofReal (Figure5SharedExpansion.Reference.eval_mem R base T (pk,ct)).1]

/-- A direct acceptance bound for the actual shared ideal noise-expansion
reference, relative to seeded-design normal-form LWE. The monitor may keep
adaptive controls and exact measured `.sim`, including on other users' cts. -/
theorem seeded_reference_event_gap (R : Reference p Z (PublicView p u c) a d)
    (base : Ietf.Primitives) (z : Fin u → Ietf.Bytes 16) (recv : Fin c → Fin u) (m : Fin c → Field p) :
    let publish := fun rk re => let pk := truePublic base z rk; (pk,trueBody base recv m pk re)
    let F := seededKernel R base
    |sharedScore R base publish - Hybrid.win (event base z recv m F false false)| ≤
      (((u.choose 2 : ℝ)+(c.choose 2 : ℝ))*seedMass p + (c:ℝ)*(d:ℝ)*(2*Real.sqrt ((12*(a:ℝ)+16)*seedMass p))) +
      (|Hybrid.win (event base z recv m F true true) - Hybrid.win (event base z recv m F false true)| +
       |Hybrid.win (event base z recv m F false true) - Hybrid.win (event base z recv m F false false)|) := by
  intro publish F
  have connect : Hybrid.win (event base z recv m F true true) = independentScore R base publish := by
    rw [Figure5SharedRows.Seeded.real_eq_raw]
    unfold Hybrid.win independentScore
    simp only [Figure5QuantumCPA.atom_bind]
    apply congrArg (mean (Hybrid.inds u (fun _ => rowLaw p .key))); funext rk
    apply congrArg (mean (Hybrid.inds c (fun _ => rowLaw p .enc))); funext re
    exact seededKernel_true R base _ _
  have h₀ := shared_to_independent R base publish
  have h₁ := Figure5SharedRows.Seeded.event_gap base z recv m F
  rw [←connect] at h₀
  exact (abs_sub_le _ (Hybrid.win (event base z recv m F true true)) _).trans (add_le_add h₀ h₁)

end
end Frodo.Security.Figure5SharedExpansion

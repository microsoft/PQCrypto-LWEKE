import SecurityProofs.Quantum.Figure5.MeasuredFrontier
import SecurityProofs.Quantum.MeasuredFreshPrefix
import SecurityProofs.Quantum.ChallengeFramed

/-! Cumulative disturbance at the adaptively reached Figure 5 challenge.
The challenge message and salt may be drawn in advance; every prechallenge
transition, including a simulated decapsulation, is independent of them. -/
namespace Frodo.Security.Figure5MeasuredCCA
open Frodo Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumDecapInstrument
open QuantumDecapInstrument.Sequence QuantumDecapInstrument.Measured Figure5MixtureSecurity QuantumChallengeCell
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
set_option maxRecDepth 5500
set_option maxHeartbeats 160000
set_option linter.unusedSectionVars false
variable {p : Profile} {Z : Type} [Fintype Z] [LinearOrder (Derive p)]
attribute [local instance 2000] deriveEq

def challengeCharge (pr : Ietf.Primitives) (u : Setup p)
    (H : Derive p → FrontierState p Z → ℝ) (P : Program p Z true) (ψ : State Z) : ℝ :=
  mean (PMF.uniformOfFintype (Field p × Salt p)) fun ms =>
    frontier pr {u with message:=ms.1,salt:=ms.2} (fun _ _ => 0)
      (fun _ w => H (u.g u.pk,ms) w) P (uniformTable (fresh ψ))

theorem charge_bound (pr : Ietf.Primitives) (u : Setup p) (P : Program p Z true) (ψ : State Z)
    (g f d : ℕ) (fit : fits P g f d) (H : Derive p → FrontierState p Z → ℝ) (K : ℝ) (nn : 0≤K)
    (point : ∀ v : FrontierState p Z, Sparse.limited (g+d) v →
      mean (PMF.uniformOfFintype (Field p × Salt p)) (fun ms => H (u.g u.pk,ms) v) ≤ K*‖v‖^2) :
    challengeCharge pr u H P ψ ≤ K*‖ψ‖^2 := by
  unfold challengeCharge
  simp_rw [frontier_redraw]
  rw [frontier_mean]
  have hit := frontier_bound pr u _ (g+d) K nn (fun _ v h => point v h) P g f d fit 0
    (by omega) (uniformTable (fresh ψ)) (Sparse.uniform _)
  apply hit.trans_eq
  exact congrArg (fun x : ℝ => K*x^2) ((uniform_norm (X:=Derive p) (Y:=Pair p) (fresh (p:=p) ψ)).trans (fresh_norm ψ))

/-- Replace the honest sampled answer by an independent uniform answer with
its cell conditioned. The displayed mass includes all reached histories. -/
theorem conditioned_challenge (pr : Ietf.Primitives) (u : Setup p) (P : Program p Z true) (ψ : State Z)
    (g f d : ℕ) (fit : fits P g f d) :
    challengeCharge pr u (fun x w => distance (X:=Derive p) (Y:=Pair p) (Z:=Work p Z) x (Sparse.asCompressed (X:=Derive p) (Y:=Pair p) (Z:=Work p Z) w)) P ψ ≤
      (4*((g+d:ℕ):ℝ)/(Fintype.card (Field p)*Fintype.card (Salt p):ℝ))*‖ψ‖^2 := by
  apply charge_bound pr u P ψ g f d fit _ _ (by positivity)
  intro v sparse
  apply (frodo_fresh_error p (u.g u.pk) (g+d) (Sparse.asCompressed (X:=Derive p) (Y:=Pair p) (Z:=Work p Z) v) ?_).trans_eq (congrArg (fun x : ℝ => (4*((g+d:ℕ):ℝ)/(Fintype.card (Field p)*Fintype.card (Salt p):ℝ))*x^2) (Sparse.norm_to_state (X:=Derive p) (Y:=Pair p) (Z:=Work p Z) v))
  intro db z large
  apply sparse db z
  convert large using 2; ext j; simp [Sparse.live]

section
variable {X Y W : Type} [Fintype X] [Fintype Y] [Nonempty Y] [Fintype W]

def frameDistance (x : X) (v : State (W × QuantumChallengeCell.DB X Y)) : ℝ :=
  ∑ y, ‖readBranch x y v - sampleFrame x y v‖^2

end

/-- Compare the actual prechallenge table with an independently sampled
answer written into its challenge cell. The private G₂ read for the
challenge itself is excluded from the preceding public and decapsulation count. -/
theorem framed_challenge (pr : Ietf.Primitives) (u : Setup p) (P : Program p Z true) (ψ : State Z)
    (g f d : ℕ) (fit : fits P g f d) :
    challengeCharge pr u (fun x w => frameDistance (X:=Derive p) (Y:=Pair p) (W:=Work p Z) x (Sparse.asCompressed (X:=Derive p) (Y:=Pair p) (Z:=Work p Z) w)) P ψ ≤
      (4/(Fintype.card (Pair p):ℝ) + 8*((g+d:ℕ):ℝ)/(Fintype.card (Field p)*Fintype.card (Salt p):ℝ))*‖ψ‖^2 := by
  apply charge_bound pr u P ψ g f d fit _ _ (by positivity)
  intro v sparse
  let a : Field p × Salt p ↪ Derive p := ⟨fun ms => (u.g u.pk,ms),fun _ _ e => congrArg Prod.snd e⟩
  apply (fresh_frame (X:=Derive p) (Y:=Pair p) (Z:=Work p Z) a (g+d) (Sparse.asCompressed (X:=Derive p) (Y:=Pair p) (Z:=Work p Z) v) ?_).trans_eq
  · rw [show (Fintype.card (Field p × Salt p):ℝ) = (Fintype.card (Field p):ℝ)*Fintype.card (Salt p) by simp]
    exact congrArg (fun x : ℝ => (4/(Fintype.card (Pair p):ℝ) + 8*((g+d:ℕ):ℝ)/(Fintype.card (Field p)*Fintype.card (Salt p):ℝ))*x^2) (Sparse.norm_to_state (X:=Derive p) (Y:=Pair p) (Z:=Work p Z) v)
  · intro db z large
    apply sparse db z
    exact large

end
end Frodo.Security.Figure5MeasuredCCA

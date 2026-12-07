import SecurityProofs.Quantum.Figure5.MeasuredFreshChallenge
import SecurityProofs.Quantum.ChallengeWeighted

/-! Compare acceptance when a measured adaptive prefix reaches the challenge
and then resumes an arbitrary measured continuation from its shared G₂ table. -/
namespace Frodo.Security.QuantumDecapInstrument.Measured
open Frodo Figure5Profile QuantumExtract QuantumPuncture Sequence
noncomputable section
variable {p : Frodo.KEM.Profile} {X Z : Type} [LinearOrder X] [Fintype X] [Fintype Z]

def fromCompressed (mode : Mode) (pr : Ietf.Primitives) (t : Tree p X Z) (v : Ket X (G2Answer p) Z) : ℝ :=
  run mode pr t (Sparse.asCompressed (X:=X) (Y:=G2Answer p) (Z:=Z) v)

theorem fromCompressed_diff (mode : Mode) (pr : Ietf.Primitives) (t : Tree p X Z) (u v : Ket X (G2Answer p) Z) :
    |fromCompressed mode pr t u - fromCompressed mode pr t v| ≤ (‖u‖+‖v‖)*‖u-v‖ := by
  have sub : Sparse.asCompressed (X:=X) (Y:=G2Answer p) (Z:=Z) (u-v) =
      Sparse.asCompressed (X:=X) (Y:=G2Answer p) (Z:=Z) u - Sparse.asCompressed (X:=X) (Y:=G2Answer p) (Z:=Z) v := by
    ext ⟨z,db⟩
    exact congrFun (congrFun (compress_sub u v) db) z
  exact (run_diff ..).trans_eq (by rw [←sub,Sparse.compressed_norm,Sparse.compressed_norm,Sparse.compressed_norm])

open scoped Classical
local instance (priority := 2000) weightEq (X : Type) : DecidableEq X := fun a b => Classical.propDecidable (a=b)

theorem weighted_run {A : Type} [Fintype A] [Nonempty A] (addr : A ↪ X) (q : ℕ)
    (v : Ket X (G2Answer p) Z) (h : Sparse.limited q v) (mode : Mode) (pr : Ietf.Primitives)
    (t : A → G2Answer p → Tree p X Z) :
    |Figure5MixtureSecurity.mean (PMF.uniformOfFintype A) (fun i => ∑ y, fromCompressed mode pr (t i y)
        (QuantumChallengeCell.readBranch (addr i) y (Sparse.asCompressed (X:=X) (Y:=G2Answer p) (Z:=Z) v)))-
     Figure5MixtureSecurity.mean (PMF.uniformOfFintype A) (fun i => ∑ y, fromCompressed mode pr (t i y)
        (QuantumChallengeCell.sampleFrame (addr i) y (Sparse.asCompressed (X:=X) (Y:=G2Answer p) (Z:=Z) v)))| ≤
      (2*Real.sqrt (4/(Fintype.card (G2Answer p):ℝ)+8*(q:ℝ)/Fintype.card A))*Sparse.stateNorm (X:=X) (Y:=G2Answer p) (Z:=Z) v^2 := by
  have eq : (fun a b : X => (inferInstance : LinearOrder X).toDecidableEq a b) =
      (fun a b : X => Classical.propDecidable (a=b)) := Subsingleton.elim _ _
  apply (QuantumChallengeCell.weighted_gap addr q (Sparse.asCompressed (X:=X) (Y:=G2Answer p) (Z:=Z) v) ?_
    (fun i y => fromCompressed mode pr (t i y)) ?_).trans_eq
  · rw [Sparse.norm_to_state]
  · intro db z over
    apply h db z
    exact over
  · intro i y a b
    have g := fromCompressed_diff mode pr (t i y) a b
    rw [eq] at g
    exact g

end
end Frodo.Security.QuantumDecapInstrument.Measured

namespace Frodo.Security.Figure5MeasuredCCA
open Frodo Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumDecapInstrument
open QuantumDecapInstrument.Sequence QuantumDecapInstrument.Measured Figure5MixtureSecurity QuantumChallengeCell
open private QuantumDecapInstrument.Measured.diff_sum from SecurityProofs.Quantum.ClassicalDecapTree
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
attribute [local instance 2000] deriveEq
set_option linter.unusedSectionVars false
set_option maxHeartbeats 220000
set_option maxRecDepth 6500
variable {p : Profile} {Z : Type} [Fintype Z] [LinearOrder (Derive p)]

private theorem frontier_gap (pr : Ietf.Primitives) (u : Setup p) (D : Finset Z → FrontierState p Z → ℝ)
    (H J : Continuation p Z → FrontierState p Z → ℝ) {b : Bool} (P : Program p Z b) (v : FrontierState p Z) :
    |frontier pr u D H P v-frontier pr u D J P v| ≤
      frontier pr u (fun _ _ => 0) (fun t w => |H t w-J t w|) P v := by
  induction P generalizing v with
  | done => simp only [frontier,sub_self,abs_zero,le_refl]
  | challenge => rfl
  | gate _ _ ih | g1 _ _ ih | g2 _ _ ih | finalHash _ _ ih => exact ih _
  | observe _ _ ih => exact (QuantumDecapInstrument.Measured.diff_sum ..).trans (Finset.sum_le_sum fun o _ => ih o.2 _)
  | decap _ _ ih => exact (QuantumDecapInstrument.Measured.diff_sum ..).trans (Finset.sum_le_sum fun o _ => ih (some o.2) _)

abbrev AfterRead (p : Profile) (Z : Type) [Fintype Z] :=
  Continuation p Z → (Field p × Salt p) → Pair p → Measured.Tree p (Derive p) (Work p Z)

def continued (honest : Bool) (mode : Mode) (pr : Ietf.Primitives) (u : Setup p) (A : AfterRead p Z)
    (t : Continuation p Z) (v : FrontierState p Z) : ℝ :=
  mean (PMF.uniformOfFintype (Field p × Salt p)) fun ms => ∑ y : Pair p,
    fromCompressed mode pr (A t ms y) ((if honest then readBranch else sampleFrame)
      (u.g u.pk,ms) y (Sparse.asCompressed (X:=Derive p) (Y:=Pair p) (Z:=Work p Z) v))

/-- The message and salt are sampled upon reaching the challenge. Both
instruments feed their outcome into the same arbitrary measured continuation.
Every prechallenge measurement and classical decapsulation retains its Born
weight, including when the program can terminate without a challenge. -/
theorem continued_advantage (mode : Mode) (pr : Ietf.Primitives) (u : Setup p) (A : AfterRead p Z)
    (P : Program p Z true) (ψ : State Z) (g f d : ℕ) (fit : fits P g f d) :
    let D := fun E v => QROM.acceptMass (visibleEvent (p:=p) E) v
    let v := uniformTable (X:=Derive p) (Y:=Pair p) (Z:=Work p Z) (fresh (p:=p) ψ)
    |frontier pr u D (continued true mode pr u A) P v - frontier pr u D (continued false mode pr u A) P v| ≤
      (2*Real.sqrt (4/(Fintype.card (Pair p):ℝ) + 8*((g+d:ℕ):ℝ)/Fintype.card (Field p × Salt p)))*‖ψ‖^2 := by
  intro D v
  let K := 2*Real.sqrt (4/(Fintype.card (Pair p):ℝ) + 8*((g+d:ℕ):ℝ)/Fintype.card (Field p × Salt p))
  apply (frontier_gap pr u D _ _ P v).trans
  apply (frontier_bound pr u _ (g+d) K (by dsimp [K]; positivity) _ P g f d fit 0 (by omega) v (Sparse.uniform _)).trans_eq
  · exact congrArg (fun x : ℝ => K*x^2) ((uniform_norm (X:=Derive p) (Y:=Pair p) (fresh (p:=p) ψ)).trans (fresh_norm ψ))
  · intro t w support
    let addr : Field p × Salt p ↪ Derive p := ⟨fun ms => (u.g u.pk,ms),fun _ _ e => congrArg Prod.snd e⟩
    exact weighted_run addr (g+d) w support mode pr (A t)
end
end Frodo.Security.Figure5MeasuredCCA

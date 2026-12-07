import SecurityProofs.Quantum.MeasuredPrefix
import SecurityProofs.Quantum.ChallengeOccupancy

/-! The disturbance estimate of the independently sampled Frodo challenge
at an actual measured prefix of a shared-oracle execution. The original
branch weights are retained in both the state norm and the squared error. -/
namespace Frodo.Security.QuantumDecapInstrument.Sparse
open Frodo QuantumExtract QuantumPuncture Figure5Profile Sequence Measured
open Figure5QuantumCPA Figure5MixtureSecurity QuantumChallengeCell
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 120000
variable {X Y Z : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z] {p : Profile}

def asCompressed (v : Ket X Y Z) : EuclideanSpace ℂ (Z × (X → Option Y)) :=
  (WithLp.equiv 2 _).symm fun s => compress v s.2 s.1

theorem compressed_norm (v : Ket X Y Z) : ‖asCompressed v‖=‖v‖ := by
  apply (sq_eq_sq₀ (norm_nonneg _) (norm_nonneg _)).mp
  rw [PiLp.norm_sq_eq_of_L2,Fintype.sum_prod_type]
  exact compress_weight v

def stateNorm (v : Ket X Y Z) := ‖v‖

local instance (priority := 2000) domainEq (X : Type) : DecidableEq X := fun a b => Classical.propDecidable (a=b)

theorem norm_classical (v : Ket X Y Z) : ‖asCompressed v‖=‖v‖ := by
  have e := compressed_norm (X:=X) (Y:=Y) (Z:=Z) v
  have eq : (fun a b : X => (inferInstance : LinearOrder X).toDecidableEq a b) =
      (fun a b : X => Classical.propDecidable (a=b)) := Subsingleton.elim _ _
  rw [eq] at e
  exact e

theorem norm_to_state (v : Ket X Y Z) : ‖asCompressed v‖=stateNorm (X:=X) (Y:=Y) (Z:=Z) v := by
  apply (norm_classical v).trans
  unfold stateNorm
  have eq : (fun a b : X => (inferInstance : LinearOrder X).toDecidableEq a b) =
      (fun a b : X => Classical.propDecidable (a=b)) := Subsingleton.elim _ _
  rw [eq]

theorem fresh_at_prefix {A : Type} [Fintype A] [Nonempty A] (pr : Ietf.Primitives) (sim : Bool)
    (a : A ↪ X) (t e : Tree p X Z) (ψ : State Z) (w : Ket X (G2Answer p) Z) (n : ℕ)
    (path : Prefix pr sim t (uniformTable ψ) e w n) :
    mean (PMF.uniformOfFintype A) (fun i => distance (X:=X) (Y:=G2Answer p) (Z:=Z) (a i) (asCompressed (X:=X) (Y:=G2Answer p) (Z:=Z) w)) ≤
      (4*(n:ℝ)/Fintype.card A)*‖w‖^2 := by
  have sparse : limited (X:=X) (Y:=G2Answer p) (Z:=Z) n w := by simpa only [Nat.zero_add] using path_limited path 0 (uniform ψ)
  exact (fresh_error (X:=X) (Y:=G2Answer p) (Z:=Z) a n (asCompressed (X:=X) (Y:=G2Answer p) (Z:=Z) w) sparse).trans_eq (congrArg (fun r : ℝ => (4*n/Fintype.card A)*r^2) (norm_classical (X:=X) (Y:=G2Answer p) (Z:=Z) w))

end
end Frodo.Security.QuantumDecapInstrument.Sparse

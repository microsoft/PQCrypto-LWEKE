import SecurityProofs.Quantum.Tagged.CPAMatrix
import SecurityProofs.Quantum.Tagged.CPABound

namespace Frodo.Security.QuantumTagged.CPA.Matrix
open Frodo Figure5Profile Figure5MixtureSecurity QROM QuantumPuncture
open PKE.Rectangular Theorem3MultiUser SHAKEMatrix
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxRecDepth 7500
set_option maxHeartbeats 850000

variable {p : Profile} {S K W : Type} {u cap lanes w : ℕ}
variable [Fintype S] [Nonempty S] [Fintype K] [Nonempty K] [Fintype W]
local instance : NeZero (2 ^ p.d) := ⟨pow_ne_zero p.d (by norm_num)⟩
local notation "AType" => Attack (Pub p) (Field p) S (Ctxt p) K W u cap lanes w
local notation "χ" => Figure5SharedRows.table3 p
local notation "Z" => Figure5Profile.Field p

/-- Frodo's exact Table 3 error law and independent uniform design matrices.
The coherent controller can perform classical measurements between layers,
but receives the challenges upfront and has no decapsulation access. -/
theorem theoremtwo_matrix (base : Ietf.Primitives) (eg : Raw p → Word w) (ef : K → Word w) (A : AType)
    (D Q η : ℕ) (fit : ∀ pk ct s z, QuantumParallel.Controlled.Fits (A.tree pk ct s z) D Q) :
    |game (keys p u) (enc base) eg ef A true-game (keys p u) (enc base) eg ef A false| ≤
    2*Real.sqrt ((D:ℝ)*(multiMatrixColAdv u 8 χ (matrixColTest χ (kernel base eg ef A)) +
      multiMatrixRowAdv u cap 8 χ (kernel base eg ef A) + blindLoss Z S u cap Q η)) +
      ((u*cap).choose 2:ℝ)/((Fintype.card Z:ℝ)*(Fintype.card S:ℝ)) := by
  apply game_gap_matrix base eg ef A D Q fit
  rw [ideal_score]
  refine (mean_mono _ (fun pk _ => ?_)).trans_eq (const_mean _ _)
  refine (mean_mono _ (fun rows _ => ?_)).trans_eq (const_mean _ _)
  exact monitor_blind eg ef A D Q η fit pk (fun i => body (rows i.1 i.2) 0)

end
end Frodo.Security.QuantumTagged.CPA.Matrix

import SecurityProofs.Quantum.Tagged.AdaptiveTape
import SecurityProofs.Quantum.JointProgramming

/-! The exact final-table-only swap, before any comparison or substitution of
G. The evaluator still uses real decapsulation and the fixed original G. -/
namespace Frodo.Security.Tagged.Adaptive

open Games QROM QuantumPuncture Figure5MixtureSecurity
open SHAKEMatrix (flat)
open QuantumJointProgramming (program mean_program)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxRecDepth 6000
set_option maxHeartbeats 3500000

variable {PK SK C M Salt R K W : Type} {u cap lanes w : ℕ}

/-- Prospective ciphertexts and candidate keys are retained privately. A
strategy sees only its next issued pair, never this entire function. -/
def answerTape (P : STU.Base PK SK C M R) (keys : Fin u → Key PK SK M)
    (x : MsgTape M Salt u cap) (r : DeriveTape R u cap) (z : ReplyTape K u cap) :
    Slot u cap → Reply C Salt K := fun i => issueReply P (keys i.1) (x i) (r i) (z i)

variable [Fintype PK] [Fintype C] [Fintype M] [Fintype Salt] [Fintype K] [Nonempty K]
  [DecidableEq C] [DecidableEq Salt]
local notation "G" => GTable M Salt R
local notation "F" => FTable PK M C Salt K
local notation "X" => MsgTape M Salt u cap
local notation "ZZ" => ReplyTape K u cap

/-- The F-only exact law with G fixed. No G transformation or G-related
collision hypothesis is needed: only injectivity of the actual prospective
final addresses under the original G. -/
theorem mean_final_program (P : STU.Base PK SK C M R) (keys : Fin u → Key PK SK M)
    (x : X) (g : G) (distinct : Function.Injective (finalRows P keys x (g ∘ x)))
    (L : F → ZZ → ℝ) :
    mean (flat F) (fun f => L f (f ∘ finalRows P keys x (g ∘ x))) =
    mean (flat F) (fun f => mean (flat ZZ) (fun z =>
      L (program ⟨finalRows P keys x (g ∘ x),distinct⟩ f z) z)) := by
  let a : Slot u cap ↪ FAddr PK M C Salt := ⟨finalRows P keys x (g ∘ x),distinct⟩
  change mean (flat F) (fun f => L f (f ∘ a)) =
    mean (flat F) (fun f => mean (flat ZZ) (fun z => L (program a f z) z))
  exact QuantumJointProgramming.mean_program_enumerations (I:=FAddr PK M C Salt) (J:=Slot u cap)
    (Y:=K) a L (inferInstanceAs (Fintype F)) (inferInstanceAs (Fintype ZZ))

variable [Fintype W]

/-- Specialization to a complete adaptive real-branch run at fixed G.
The selected F is used from the start, including at public queries on
unregistered keys and at permitted decapsulation before a challenge. -/
theorem start_final_program (P : STU.Base PK SK C M R) (e : Encoding R K w)
    (keys : Fin u → Key PK SK M) (x : X) (g : G)
    (A : Strategy PK M C Salt K W u lanes w)
    (distinct : Function.Injective (finalRows P keys x (g ∘ x))) :
    mean (flat F) (fun f =>
      start P e keys g f (answerTape P keys x (g ∘ x) (f ∘ finalRows P keys x (g ∘ x))) A) =
    mean (flat F) (fun f => mean (flat ZZ) (fun z =>
      start P e keys g (program ⟨finalRows P keys x (g ∘ x),distinct⟩ f z)
        (answerTape P keys x (g ∘ x) z) A)) :=
  mean_final_program P keys x g distinct (fun f z => start P e keys g f (answerTape P keys x (g ∘ x) z) A)

end
end Frodo.Security.Tagged.Adaptive

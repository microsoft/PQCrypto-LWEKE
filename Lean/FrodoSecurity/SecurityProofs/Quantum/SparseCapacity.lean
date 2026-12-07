import SecurityProofs.Quantum.SparseBudget
import SecurityProofs.Quantum.SparseObserver

/-! Branchwise storage and re-encryption budget for the complete PKE observer.
Each decision, including private extraction and monitored misses, inherits a
bound on occupied G₂ records from the original attacker's query budget. -/
namespace Frodo.Security.QuantumSparseStorage
open Frodo Figure5Profile Figure5QuantumCPA Figure5MeasuredCCA Figure5MeasuredCompiler
open QuantumDecapInstrument QuantumPuncture Sequence
open Figure5QuantumMonitor (Secrets)
open QuantumAdaptiveLoose Figure5MeasuredCCA.Loose
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
attribute [local instance 2200] Figure5MeasuredCCA.deriveEq
set_option linter.unusedSectionVars false
set_option maxRecDepth 6000
set_option maxHeartbeats 300000
variable {p : Profile} [LinearOrder (Derive p)] {Z : Type} [Fintype Z]

/-- The actual recovery observer starts empty and every nonzero intermediate
branch fits q_G + q_D slots, including measurements on either side of challenge. -/
theorem observer_capacity (B : QROM.Budget) (pr : Ietf.Primitives) (A : Strategy p Z)
    (bound : boundedStrategy A B) (fb : Field p) (pk : Pub p) (c : Body p) (s : Salt p)
    (g : G₁ p) (published : Field p) (f : F p) (k : Secrets p) :
    let u := cleanSetup pk fb g f
    let task := Prefix.family pr A fb pk c s g published f
    let init := start (p:=p) (A.initial pk)
    run pr u (c,s) published k (A.play pk) false init = hit task.tree k task.input ∧
    FitsStorage (B.q+B.qD) pr u (c,s) published k (A.play pk) false init :=
  ⟨observer_refines .., fitsStorage_of_budget _ _ _ _ _ _ _ false _ 0 _ _ _ (bound pk) (by omega) (start_supported _)⟩

end
end Frodo.Security.QuantumSparseStorage

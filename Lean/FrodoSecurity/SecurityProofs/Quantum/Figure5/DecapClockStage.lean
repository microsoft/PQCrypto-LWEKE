import SecurityProofs.Quantum.Figure5.DecapClockBridge

/-! Package the abstract decap equalities against the actual enumerated stage
used by `FullClock.decapStage`. -/
namespace Frodo.Security.Figure5MeasuredMulti.Parallel.StoppedClock.DecapBridge
open Frodo Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumDecapInstrument Sequence
open QuantumParallel.Shared
open Figure5MeasuredCompiler (changeDB)
open SimFactor.AddressRecovery (simStage)
open Figure5SharedExpansion (RefTree K)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxRecDepth 7500
set_option maxHeartbeats 1300000
attribute [local instance] Figure5Profile.finitePub Figure5QuantumCPA.bodyFinite Figure5QuantumCPA.inputFinite
attribute [local instance 2200] Figure5MeasuredCCA.deriveEq
variable {p : Profile} {Z : Type} [Fintype Z] [LinearOrder (Derive p)]
local notation "B" => Z × DB (Derive p) (Pair p)
local notation "V" => K p Z

abbrev stage (pr : Ietf.Primitives) (r : Request p (Derive p)) (J : Fintype B) : @AddressClock.Stage B (Addr p) J :=
  (simStage (Z:=Z) pr r r.hashF).enumerate J

/-- `Stage.enumerate` only swaps finite enumerations, not the actual private
projection or the genuine post-hash operator. -/
theorem stage_continue (pr : Ietf.Primitives) (r : Request p (Derive p)) (J : Fintype B)
    (v : V) (t : Option (Derive p)) (k : Field p) :
    let s := stage pr r J
    changeDB (s.ordinary t (s.prep.branch v t) k) = Measured.branch .sim pr r (changeDB v) t k :=
  continue_basis pr r v t k

/-- Exact score against the re-enumerated stage, for either clock position. -/
theorem stage_stop (pr : Ietf.Primitives) (r : Request p (Derive p)) (J : Fintype B)
    (E : Finset (Addr p)) (no yes : Field p) (hne : no ≠ yes) (i : Fin 2) (v : V) :
    let s := stage pr r J
    Figure5SharedExpansion.run pr (stop r E no yes i) (changeDB v) =
      ∑ t : Option (Derive p), @AddressClock.labelMass B (Addr p) J E (s.label t ⟨i.val,i.isLt⟩) (s.prep.branch v t) := by
  dsimp only [stage, AddressClock.Stage.enumerate, SimFactor.AddressRecovery.simStage,
    AddressClock.measuredStage, QuantumParallel.Shared.Control.enumerate, SimFactor.extractionInstrument]
  refine (decap_stop_eq pr r E no yes hne i v).trans ?_
  apply Finset.sum_congr rfl; intro t _
  apply labelMass_enumerate

end
end Frodo.Security.Figure5MeasuredMulti.Parallel.StoppedClock.DecapBridge

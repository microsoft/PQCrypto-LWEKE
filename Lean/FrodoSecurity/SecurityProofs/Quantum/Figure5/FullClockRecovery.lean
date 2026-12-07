import SecurityProofs.Quantum.Figure5.FullClockScore
import SecurityProofs.Quantum.Figure5.ExpansionTransfer.SharedSeeded

/-! The tester evaluates a uniformly selected stopped clock, rather than
summing the advantages of its individual positions. -/
namespace Frodo.Security.Figure5MeasuredMulti.Parallel.StoppedClock
open Frodo Games Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumDecapInstrument
open QuantumParallel.Shared QuantumDecapInstrument.Aligned
open Figure5MixtureSecurity Figure5Expansion
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
attribute [local instance] Figure5Profile.finitePub Figure5QuantumCPA.bodyFinite Figure5QuantumCPA.inputFinite
set_option linter.unusedSectionVars false
set_option maxRecDepth 8000
set_option synthInstance.maxSize 3400
set_option maxHeartbeats 500000
local instance (priority := 2100) recDeriveEq (p : Profile) [o : LinearOrder (Derive p)] : DecidableEq (Derive p) := o.toDecidableEq
local instance (priority := 2000) recDBFinite (D A : Type) [LinearOrder D] [Fintype D] [Fintype A] : Fintype (D → Option A) :=
  @Pi.instFintype D (fun _ => Option A) (fun a b => LinearOrder.toDecidableEq a b) inferInstance fun _ => inferInstance
variable {p : Profile} {W : Type} [Fintype W] [LinearOrder (Derive p)] {n u cap : ℕ}

theorem recover_compiled_mean (O : FullClock.ClockInput p u cap) (mark : Finset (Addr p))
    (no yes : Field p) (neq : no ≠ yes) (P : Program p W n u)
    (D Q d : ℕ) (fit : Parallel.Fits P D Q d) (h : History p u cap) (pos : 0 < 2*Q+2*d)
    (v : IssuanceState p (Parallel.Work p W n)) (unit : ‖v‖ = 1) :
    letI : Nonempty (Fin (2*Q+2*d)) := ⟨⟨0,pos⟩⟩
    ∑ x ∈ mark, (AddressClock.recover (FullClock.clockTree (publicOps (W:=W)) O P h) v unit (2*Q+2*d)
      (FullClock.clock_fits (publicOps (W:=W)) O P D Q d fit h) (some x)).toReal =
    mean (SHAKEMatrix.flat (Fin (2*Q+2*d))) (fun i =>
      Figure5SharedExpansion.run O.pr (compile (fromClock O) mark no yes P h i.val)
        (changeIso (X:=Derive p) (Y:=Pair p) (Z:=Wire p W n) v)) := by
  rw [AddressClock.recover_event _ v unit _ _ pos mark, ←compile_occurrences O mark no yes neq P D Q d fit h v]
  simp only [mean,SHAKEMatrix.flat,PMF.uniformOfFintype_apply,Fintype.card_fin,ENNReal.toReal_inv,
    ENNReal.toReal_natCast,←Finset.mul_sum,div_eq_mul_inv,mul_comm]

end
end Frodo.Security.Figure5MeasuredMulti.Parallel.StoppedClock

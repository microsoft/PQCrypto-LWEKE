import SecurityProofs.Quantum.Figure5.FullClockRecovery
import SecurityProofs.Quantum.Figure5.ExpansionTransfer.RandomizedSeeded

/-! A seeded-design test that actually calls the stopped adaptive clock.
The event may depend on the marks; none of the continued operations does. -/
namespace Frodo.Security.Figure5MeasuredMulti.Parallel.StoppedClock
open Frodo Games Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumDecapInstrument
open QuantumParallel.Shared QuantumDecapInstrument.Aligned QuantumDecapInstrument.Sequence
open Figure5Expansion Figure5MixtureSecurity Figure5SharedExpansion
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
attribute [local instance] Figure5Profile.finitePub Figure5QuantumCPA.bodyFinite Figure5QuantumCPA.inputFinite
set_option maxRecDepth 8000
set_option synthInstance.maxSize 3400
set_option maxHeartbeats 600000
set_option linter.unusedSectionVars false
local instance (priority := 2100) shDeriveEq (p : Profile) [o : LinearOrder (Derive p)] : DecidableEq (Derive p) := o.toDecidableEq
local instance (priority := 2000) shDBFinite (D A : Type) [LinearOrder D] [Fintype D] [Fintype A] :
  @Fintype (D → Option A) := @Pi.instFintype D (fun _ => Option A) (fun a b => LinearOrder.toDecidableEq a b)
    inferInstance fun _ => inferInstance
variable {p : Profile} {W : Type} [Fintype W] [LinearOrder (Derive p)] {n u cap N : ℕ}
local notation "L" => Wire p W n
local notation "V" => IssuanceState p (Parallel.Work p W n)
local notation "C" => changeIso (X:=Derive p) (Y:=Pair p) (Z:=L)
local notation "View" => PublicView p u N
open Figure5SharedRows.Seeded (event truePublic trueBody)

/-- The index is sampled once outside the shared-table execution. The
reference evaluator starts with a single uniform table (zero occupied cells
in the compressed coordinates). -/
theorem recovery_eq_reference {I : Type} (O : FullClock.ClockInput p u cap) (x : I)
    (A : I → Published p u cap) (M : I → Finset (Addr p))
    (P : I → Parallel.Program p W n u) (h : I → History p u cap)
    (ψ : I → State L) (unit : ∀ y, ‖ψ y‖=1) (no yes : Field p) (neq : no ≠ yes)
    (D Q d : ℕ) (fit : ∀ y, Parallel.Fits (P y) D Q d) (pos : 0<2*Q+2*d)
    (inputs : A x = fromClock O) (base : Ietf.Primitives) (T : Table p)
    (agree : O.pr = primitives p base T) (v : V) (norm : ‖v‖ = 1)
    (init : C v = uniformTable (X:=Derive p) (Y:=Pair p) (Z:=L) (ψ x)) :
    letI : Nonempty (Fin (2*Q+2*d)) := ⟨⟨0,pos⟩⟩
    ∑ a ∈ M x, (AddressClock.recover (FullClock.clockTree (publicOps (W:=W)) O (P x) (h x)) v norm
      (2*Q+2*d) (FullClock.clock_fits (publicOps (W:=W)) O (P x) D Q d (fit x) (h x)) (some a)).toReal =
    mean (SHAKEMatrix.flat (Fin (2*Q+2*d))) (fun i =>
      (reference A M (fun _ => i.val) no yes P h ψ unit D Q d fit).eval base T x) := by
  letI : Nonempty (Fin (2*Q+2*d)) := ⟨⟨0,pos⟩⟩
  have eq := recover_compiled_mean O (M x) no yes neq (P x) D Q d (fit x) (h x) pos v norm
  refine eq.trans ?_
  apply congrArg (mean (SHAKEMatrix.flat (Fin (2*Q+2*d)))); funext i
  change Figure5SharedExpansion.run O.pr (compile (fromClock O) (M x) no yes (P x) (h x) i.val) (C v) =
    Figure5SharedExpansion.run (primitives p base T) (compile (A x) (M x) no yes (P x) (h x) i.val)
      (uniformTable (X:=Derive p) (Y:=Pair p) (Z:=L) (ψ x))
  rw [init,inputs,agree]

end
end Frodo.Security.Figure5MeasuredMulti.Parallel.StoppedClock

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
local instance (priority := 2100) lweDeriveEq (p : Profile) [o : LinearOrder (Derive p)] : DecidableEq (Derive p) := o.toDecidableEq
local instance (priority := 2000) lweDBFinite (D A : Type) [LinearOrder D] [Fintype D] [Fintype A] :
  @Fintype (D → Option A) := @Pi.instFintype D (fun _ => Option A) (fun a b => LinearOrder.toDecidableEq a b)
    inferInstance fun _ => inferInstance
variable {p : Profile} {W : Type} [Fintype W] [LinearOrder (Derive p)] {n u cap N : ℕ}
local notation "L" => Wire p W n
local notation "V" => IssuanceState p (Parallel.Work p W n)
local notation "C" => changeIso (X:=Derive p) (Y:=Pair p) (Z:=L)
local notation "View" => PublicView p u N
open Figure5SharedRows.Seeded (event truePublic trueBody)

/-- Both hardness terms are measured *after* sampling the same uniform
clock stop as in `recover_compiled_mean`. No factor of `Q` or of the slot
count multiplies the seeded-design advantages. -/
theorem seeded_clock_gap (A : View → Published p u cap) (M : View → Finset (Addr p))
    (P : View → Parallel.Program p W n u) (h : View → History p u cap)
    (ψ : View → State L) (unit : ∀ y, ‖ψ y‖=1) (no yes : Field p)
    (D Q d : ℕ) (fit : ∀ y, Parallel.Fits (P y) D Q d) (pos : 0<2*Q+2*d)
    (base : Ietf.Primitives) (z : Fin u → Ietf.Bytes 16) (recv : Fin N → Fin u) (m : Fin N → Field p) :
    letI : Nonempty (Fin (2*Q+2*d)) := ⟨⟨0,pos⟩⟩
    let μ := SHAKEMatrix.flat (Fin (2*Q+2*d))
    let R := fun i : Fin (2*Q+2*d) => reference A M (fun _ => i.val) no yes P h ψ unit D Q d fit
    let pub := fun rk re => let pk := truePublic base z rk; (pk,trueBody base recv m pk re)
    let test := fun k e => μ.bind fun i => event base z recv m (seededKernel (R i) base) k e
    |mean μ (fun i => sharedScore (R i) base pub) - Hybrid.win (test false false)| ≤
      (((u.choose 2 : ℝ)+(N.choose 2 : ℝ))*seedMass p + (N:ℝ)*(d:ℝ)*(2*Real.sqrt ((12*((Q+d:ℕ):ℝ)+16)*seedMass p))) +
      (|Hybrid.win (test true true) - Hybrid.win (test false true)| +
       |Hybrid.win (test false true) - Hybrid.win (test false false)|) := by
  intro μ R pub test
  exact randomized_seeded_reference_gap μ R base z recv m

end
end Frodo.Security.Figure5MeasuredMulti.Parallel.StoppedClock

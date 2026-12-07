import SecurityProofs.Quantum.Figure5.ClockTesterInputs

/-! Pointwise use of the compiled reference on authentic honest publications.
No assumption about independence of the actual incoming ket is made. -/
namespace Frodo.Security.Figure5MeasuredMulti.Parallel.StoppedClock
open Frodo Games Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumDecapInstrument
open QuantumParallel.Shared QuantumDecapInstrument.Aligned QuantumDecapInstrument.Sequence
open Figure5Expansion Figure5MixtureSecurity Figure5SharedExpansion
open Figure5SharedRows.Seeded (truePublic trueBody)
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
attribute [local instance] Figure5Profile.finitePub Figure5QuantumCPA.bodyFinite Figure5QuantumCPA.inputFinite
set_option maxRecDepth 8000
set_option synthInstance.maxSize 3400
set_option maxHeartbeats 600000
set_option linter.unusedSectionVars false
attribute [local instance 2100] bankDerive
attribute [local instance 2000] bankDB
variable {p : Profile} {W : Type} [Fintype W] [LinearOrder (Derive p)] {n u cap N : ℕ}
local notation "L" => Wire p W n
local notation "V" => IssuanceState p (Parallel.Work p W n)
local notation "View" => PublicView p u N
local notation "C" => changeIso (X:=Derive p) (Y:=Pair p) (Z:=L)

def honestView (base : Ietf.Primitives) (T : Table p) (slots : Fin N ≃ Slot u cap)
    (coins : Fin u → KeyCoins p) (core : CoreTape p u cap) : View :=
  let pk := truePublic base (fun i => (coins i).2.1) (fun i => T .key (coins i).1)
  (pk,trueBody base (fun i => (slots i).1) (fun i => (core (slots i)).1.1) pk (fun i => T .enc (core (slots i)).2.1))

def clockCoins (coins : Fin u → KeyCoins p) (core : CoreTape p u cap) (f : F p) (g : G₁ p)
    (z : KeyTape p u cap) : ClockCoins p u cap :=
  ⟨fun i => (coins i).2.1,fun i => (coins i).2.2,fun i => (core i).1.2,z,g,f⟩

/-- This pointwise score covers the actual shared expansion and actual
continuation on both public and measured steps. The independent tester
receives precisely these public labels, not the hidden row addresses. -/
theorem honest_reference_score (base : Ietf.Primitives) (T : Table p) (slots : Fin N ≃ Slot u cap)
    (coins : Fin u → KeyCoins p) (tape : Tape p u cap) (core : CoreTape p u cap)
    (f : F p) (g : G₁ p) (z : KeyTape p u cap) (A : Parallel.Strategy p W n u)
    (M : View → Finset (Addr p)) (no yes : Field p) (neq : no ≠ yes)
    (D Q d : ℕ) (fits : ∀ pk, Parallel.Fits (A.play pk) D Q d) (pos : 0<2*Q+2*d)
    (v : V) (unit : ‖v‖=1)
    (init : C v = uniformTable (X:=Derive p) (Y:=Pair p) (Z:=L)
      (Figure5MeasuredCCA.fresh (A.initial (honestView base T slots coins core).1))) :
    letI : Nonempty (Fin (2*Q+2*d)) := ⟨⟨0,pos⟩⟩
    let cfg := generate (primitives p base T) coins tape g f
    let V₀ := honestView base T slots coins core
    let O : FullClock.ClockInput p u cap :=
      ⟨primitives p base T,cfg,coreCipher (primitives p base T) cfg.keys core,z⟩
    let P := A.play V₀.1
    let E := clockCoins coins core f g z
    (∑ a ∈ M V₀, (AddressClock.recover (FullClock.clockTree (publicOps (W:=W)) O P Hist.empty) v unit
      (2*Q+2*d) (FullClock.clock_fits (publicOps (W:=W)) O P D Q d (fits V₀.1) Hist.empty) (some a)).toReal) =
    mean (SHAKEMatrix.flat (Fin (2*Q+2*d))) (fun i =>
      (referenceFor E slots A M i.val no yes D Q d fits).eval base T V₀) := by
  intro cfg V₀ O P E
  have input : E.publication slots V₀ = fromClock O := fromLabels_shared base T slots coins tape core g f z
  exact recovery_eq_reference O V₀ (E.publication slots) M (fun x => A.play x.1) (fun _ => Hist.empty)
    (fun x => Figure5MeasuredCCA.fresh (A.initial x.1)) (fun x => (Figure5MeasuredCCA.fresh_norm _).trans (A.unit x.1))
    no yes neq D Q d (fun x => fits x.1) pos input base T rfl v unit init

end
end Frodo.Security.Figure5MeasuredMulti.Parallel.StoppedClock

import SecurityProofs.Quantum.Figure5.FullClockSharedScore
import SecurityProofs.Quantum.Figure5.ClockPublishedLabels
import SecurityProofs.Quantum.Figure5.ClockSaltBlind

/-! Fix the external salt, message, prekey, fallback, Gen-coin, and ordinary
ROM tapes, but not the raw expansion addresses or the raw table. This is
the dependency structure used by the shared-to-independent tester. -/
namespace Frodo.Security.Figure5MeasuredMulti.Parallel.StoppedClock
open Frodo Games Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumDecapInstrument
open QuantumParallel.Shared QuantumDecapInstrument.Aligned QuantumDecapInstrument.Sequence
open Figure5Expansion Figure5MixtureSecurity Figure5SharedExpansion
open Figure5MultiParallelCPA (MultiSecrets multiMarked)
open Figure5MeasuredCCA (fresh)
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
attribute [local instance] Figure5Profile.finitePub Figure5QuantumCPA.bodyFinite Figure5QuantumCPA.inputFinite
set_option maxRecDepth 8000
set_option synthInstance.maxSize 3400
set_option maxHeartbeats 600000
set_option linter.unusedSectionVars false
local instance (priority := 2100) bankDerive (p : Profile) [o : LinearOrder (Derive p)] : DecidableEq (Derive p) := o.toDecidableEq
local instance (priority := 2000) bankDB (D A : Type) [LinearOrder D] [Fintype D] [Fintype A] :
  Fintype (D → Option A) := @Pi.instFintype D (fun _ => Option A) (fun a b => LinearOrder.toDecidableEq a b)
    inferInstance fun _ => inferInstance
variable {p : Profile} {W : Type} [Fintype W] [LinearOrder (Derive p)] {n u cap N : ℕ}
local notation "L" => Wire p W n
local notation "View" => PublicView p u N

/-- These inputs remain independent of expansion addresses and of its raw
shared table. The secret tapes used for the terminal predicate are separate. -/
structure ClockCoins (p : Profile) (u cap : ℕ) where
  matrixCoin : Fin u → Ietf.Bytes 16
  fallback : Fin u → Field p
  salts : Slot u cap → Salt p
  keys : KeyTape p u cap
  g : G₁ p
  f : F p

def ClockCoins.publication (E : ClockCoins p u cap) (slots : Fin N ≃ Slot u cap) (v : View) : Published p u cap :=
  fromLabels slots E.salts v.1 v.2 E.fallback E.keys E.g E.f

/-- The stop tester for this controller. Its terminal predicate may read a
hidden tape; neither its public transcript constructor nor its initial state
can read anything from that tape. -/
def referenceFor (E : ClockCoins p u cap) (slots : Fin N ≃ Slot u cap)
    (A : Parallel.Strategy p W n u) (M : View → Finset (Addr p)) (i : ℕ) (no yes : Field p)
    (D Q d : ℕ) (ok : ∀ pk, Parallel.Fits (A.play pk) D Q d) : Reference p L View (Q+d) d :=
  reference (E.publication slots) M (fun _ => i) no yes (fun v => A.play v.1) (fun _ => Hist.empty)
    (fun v => fresh (A.initial v.1)) (fun v => (Figure5MeasuredCCA.fresh_norm _).trans (A.unit v.1)) D Q d (fun v => ok v.1)

open private Figure5MeasuredMulti.zeroSlot from SecurityProofs.Quantum.Figure5.MeasuredMulti

/-- The exact clock input reconstructed from the public tester inputs. The
zero decoder matrix is never inspected by the simulated instrument. -/
def Published.toClock (x : Published p u cap) (pr : Ietf.Primitives) : FullClock.ClockInput p u cap :=
  ⟨pr,⟨(fun j => (x.pub j,(fun _ _ => 0),x.fallback j)),(fun _ _ => Figure5MeasuredMulti.zeroSlot p),x.g,x.f⟩,
    x.cipher,x.candidate⟩

@[simp] theorem fromClock_toClock (x : Published p u cap) (pr : Ietf.Primitives) :
    fromClock (x.toClock pr) = x := by cases x; rfl

private theorem uniform_change_norm {X Y Z : Type} [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z]
    [LinearOrder X] (ψ : State Z) (h : ‖ψ‖=1) :
    let v := changeIso (X:=X) (Y:=Y) (Z:=Z) (uniformTable (X:=X) (Y:=Y) (Z:=Z) ψ)
    @norm (State (Z × DB X Y)) _ v = 1 := by
  intro v
  exact ((changeIso (X:=X) (Y:=Y) (Z:=Z)).norm_map _).trans ((uniform_norm (X:=X) (Y:=Y) (Z:=Z) ψ).trans h)

/-- A reference clock with no secret inputs besides the ordinary simulator
fallback key. It can be applied to actual or ideal published bodies. -/
def clockFor (A : Parallel.Strategy p W n u) (x : Published p u cap) (pr : Ietf.Primitives)
    (D Q d : ℕ) (ok : ∀ pk, Parallel.Fits (A.play pk) D Q d) :
    Figure5ClockBlind.Clock (Basis p W n) (Addr p) (2*Q+2*d) where
  tree := FullClock.clockTree (publicOps (W:=W)) (x.toClock pr) (A.play x.pub) Hist.empty
  input := changeIso (X:=Derive p) (Y:=Pair p) (Z:=L)
    (uniformTable (X:=Derive p) (Y:=Pair p) (Z:=L) (fresh (A.initial x.pub)))
  unit := uniform_change_norm (X:=Derive p) (Y:=Pair p) (Z:=L) _
    ((Figure5MeasuredCCA.fresh_norm _).trans (A.unit x.pub))
  fit := FullClock.clock_fits (publicOps (W:=W)) (x.toClock pr) (A.play x.pub) D Q d (ok x.pub) Hist.empty

/-- Uniform choice of a compiled stop is literally the ordinary clock event
on this public-label input, even for ideal LWE-supplied bodies. -/
theorem public_clock_reference (E : ClockCoins p u cap) (slots : Fin N ≃ Slot u cap)
    (A : Parallel.Strategy p W n u) (M : View → Finset (Addr p)) (no yes : Field p) (neq : no ≠ yes)
    (D Q d : ℕ) (ok : ∀ pk, Parallel.Fits (A.play pk) D Q d) (pos : 0<2*Q+2*d)
    (base : Ietf.Primitives) (T : Table p) (x : View) :
    letI : Nonempty (Fin (2*Q+2*d)) := ⟨⟨0,pos⟩⟩
    (clockFor A (E.publication slots x) (primitives p base T) D Q d ok).success (M x) =
      mean (SHAKEMatrix.flat (Fin (2*Q+2*d))) (fun i =>
        (referenceFor E slots A M i.val no yes D Q d ok).eval base T x) := by
  let PR := E.publication slots x
  let O := PR.toClock (primitives p base T)
  let cl := clockFor A PR (primitives p base T) D Q d ok
  have init : changeIso (X:=Derive p) (Y:=Pair p) (Z:=L) cl.input =
      uniformTable (X:=Derive p) (Y:=Pair p) (Z:=L) (fresh (A.initial x.1)) := by
    simp only [cl,clockFor,changeIso_apply,Figure5MeasuredCompiler.change_twice_ket]
    rfl
  exact recovery_eq_reference O x (E.publication slots) M (fun y => A.play y.1) (fun _ => Hist.empty)
    (fun y => fresh (A.initial y.1)) (fun y => (Figure5MeasuredCCA.fresh_norm _).trans (A.unit y.1))
    no yes neq D Q d (fun y => ok y.1) pos (fromClock_toClock PR _).symm base T rfl cl.input cl.unit init

end
end Frodo.Security.Figure5MeasuredMulti.Parallel.StoppedClock

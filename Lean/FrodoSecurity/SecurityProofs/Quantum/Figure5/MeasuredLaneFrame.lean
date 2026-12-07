import SecurityProofs.Quantum.AlignedLaneAlgebra
import SecurityProofs.Quantum.Figure5.MeasuredBatchTransport
import SecurityProofs.Quantum.TransportUnitaryLayer
import SecurityProofs.Quantum.Figure5.MeasuredMultiTape
import SecurityProofs.Quantum.Figure5.MeasuredMultiParallel

/-! The real typed Figure 5 lane operations, their one-round joint monitor,
and compressed database frame alignment. The monitor examines a union over
all active lanes, not a sequence of observations interspersed with replies.-/
namespace Frodo.Security.Figure5MeasuredMulti.Parallel
open Frodo Games Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumDecapInstrument
open QROM QuantumDecapInstrument.Sequence QuantumDecapInstrument.Aligned
open QuantumParallel.Shared.Transport
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub Figure5QuantumCPA.inputFinite
set_option linter.unusedSectionVars false
set_option maxRecDepth 8000
set_option synthInstance.maxSize 3000
set_option maxHeartbeats 380000
variable {p : Profile} {W : Type} [Fintype W] [LinearOrder (Derive p)] {n : ℕ}
attribute [local instance 2100] batchDecDerive

local notation "B" => Basis p W n
local notation "V" => IssuanceState p (Parallel.Work p W n)
local notation "L" => Wire p W n
local notation "Φ" => frameIso (X:=Derive p) (Y:=Pair p) (Z:=L)
local notation "C" => changeIso (X:=Derive p) (Y:=Pair p) (Z:=L)
local notation "Supports" => Supported (X:=Derive p) (Y:=Pair p) (Z:=L)

open Figure5MeasuredCCA (liftGate liftPort)
open private QuantumMeasuredParallel.g1 QuantumMeasuredParallel.g2 QuantumMeasuredParallel.finalHash
  QuantumMeasuredParallel.port QuantumMeasuredParallel.perm from SecurityProofs.Quantum.MeasuredParallel
open private Sequence.update Sequence.atTable from SecurityProofs.Quantum.DecapCircuit

open private Frodo.Security.Figure5MeasuredMulti.Parallel.workQuery
  Frodo.Security.Figure5MeasuredMulti.Parallel.work_keeps Frodo.Security.Figure5MeasuredMulti.Parallel.g2_keeps
  Frodo.Security.Figure5MeasuredMulti.Parallel.final_off from SecurityProofs.Quantum.Figure5.MeasuredBatchTransport
local notation "LI" => laneIso (p:=p) (W:=W) (n:=n)
private def rawG (j : Fin n) (g : G₁ p) : Unitary L :=
  liftGate (p:=p) (fixedQuery (QuantumMeasuredParallel.g1 (p:=p) (W:=W) j) g)
private def rawF (j : Fin n) (f : F p) : Unitary L :=
  liftGate (p:=p) (fixedQuery (QuantumMeasuredParallel.finalHash (p:=p) (W:=W) j) f)
private def rawQ (j : Fin n) : Port (Derive p) (Pair p) L :=
  liftPort (p:=p) (QuantumMeasuredParallel.g2 (p:=p) (W:=W) j)

local notation "G0" => Aligned.perform (X:=Derive p) (Y:=Pair p) (Z:=L)
local notation "R0" => Aligned.fetch (X:=Derive p) (Y:=Pair p) (Z:=L)
local notation "A0" => Aligned.fstack (X:=Derive p) (Y:=Pair p) (Z:=L)

private theorem lane_word (j : Fin n) (g : G₁ p) (f : F p) (v : V) :
    LI j g f v = G0 (rawF (W:=W) j f) (R0 (rawQ (p:=p) (W:=W) j) (G0 (rawG (W:=W) j g) v)) := by
  simp only [laneIso,LinearIsometryEquiv.trans_apply,Frodo.Security.Figure5MeasuredMulti.Parallel.workQuery,Aligned.perform,Aligned.fetch,rawG,rawF,rawQ,liftWork_eq]

set_option maxHeartbeats 0 in
theorem lane_joint_miss (j : Fin n) (all : List (Fin n)) (hj : j ∈ all)
    (S : Finset (Derive p)) (T : Finset (Final p)) (g : G₁ p) (f h : F p) (off : ∀ a ∉ T, h a=f a)
    (xs : List (Derive p × Pair p)) (marked : ∀ e ∈ xs, e.1 ∈ S)
    (v : V) (support : Supports (Miss all S T) v) :
    LI j g h (Φ xs v) = Φ xs (LI j g f v) := by
  let P := QuantumMeasuredParallel.g1 (p:=p) (W:=W) j
  let J := QuantumMeasuredParallel.finalHash (p:=p) (W:=W) j
  let Q := rawQ (p:=p) (W:=W) j
  let u : V := Frodo.Security.Figure5MeasuredMulti.Parallel.workQuery P g v
  let w : V := readIso (X:=Derive p) (Y:=Pair p) (Z:=L) Q u
  have hu : Supports (Miss all S T) u := Frodo.Security.Figure5MeasuredMulti.Parallel.work_keeps (p:=p) P (fun _ _ => rfl) g all S T v support
  have hw : Supports (Miss all S T) w := Frodo.Security.Figure5MeasuredMulti.Parallel.g2_keeps (p:=p) (W:=W) j all S T u hu
  have um : G0 (rawG (W:=W) j g) v = u := by simp only [Aligned.perform,rawG,u,Frodo.Security.Figure5MeasuredMulti.Parallel.workQuery,liftWork_eq,P]
  have wm : R0 Q (G0 (rawG (W:=W) j g) v) = w := by rw [um]; exact rfl
  have qAway : Aligned.readMiss Q xs (G0 (rawG (W:=W) j g) v) := by
    rw [um]
    intro e he z atAddr db
    change derivWire (p:=p) (W:=W) j z = e.1 at atAddr
    exact hu z db (fun ok => (ok j hj).1 (atAddr.symm ▸ marked e he))
  have agree : G0 (rawF (W:=W) j h) (R0 Q (G0 (rawG (W:=W) j g) v)) =
      G0 (rawF (W:=W) j f) (R0 Q (G0 (rawG (W:=W) j g) v)) := by
    rw [wm]
    have e := Frodo.Security.Figure5MeasuredMulti.Parallel.final_off (p:=p) (W:=W) j all hj S T f h off w hw
    simp only [Frodo.Security.Figure5MeasuredMulti.Parallel.workQuery,liftWork_eq] at e
    simpa only [Aligned.perform,rawF] using e
  have e := Aligned.lane_algebra (X:=Derive p) (Y:=Pair p) (Z:=L) (rawG (W:=W) j g)
    (rawF (W:=W) j f) (rawF (W:=W) j h) Q xs v qAway agree
  simp only [lane_word]
  simp only [Aligned.fstack] at e
  exact e


end
end Frodo.Security.Figure5MeasuredMulti.Parallel

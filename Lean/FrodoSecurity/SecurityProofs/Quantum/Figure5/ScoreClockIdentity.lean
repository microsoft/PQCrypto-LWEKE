import SecurityProofs.Quantum.Figure5.ScoreCarryPartial
import SecurityProofs.Quantum.Figure5.MeasuredAdaptiveClockBound

/-! Identify the reference-clock monitor with the score-carrying monitor when
both select the same public local node. The equality is structural, not a
claim that separately defined executions happen to have equal hit scores. -/
namespace Frodo.Security.Figure5MeasuredMulti.Parallel.ScoreCarry
open Frodo Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumDecapInstrument
open QuantumParallel.Shared QuantumDecapInstrument.Aligned
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5Profile.finitePub Figure5QuantumCPA.bodyFinite Figure5QuantumCPA.inputFinite
attribute [local instance 2100] scoreDeriveEq
attribute [local instance 2000] monitorDBFinite
set_option maxRecDepth 8000
set_option synthInstance.maxSize 3400
set_option maxHeartbeats 450000
set_option linter.unusedSectionVars false
variable {p : Profile} {W : Type} [Fintype W] [LinearOrder (Derive p)] {n u cap : ℕ}

def MonitorSetup.clockInput (C : MonitorSetup p u cap) : FullClock.ClockInput p u cap :=
  ⟨C.pr,C.cfg,C.c,C.out⟩

def MonitorSetup.analysis (C : MonitorSetup p u cap) : FullClock.Analysis C.clockInput where
  mD := C.mD
  mF := C.mF
  installed := C.cell
  installed_mark i := Finset.mem_image.mpr ⟨i,Finset.mem_univ _,rfl⟩
  worlds := C.worlds
  off := C.offF

open private Frodo.Security.Figure5MeasuredMulti.Parallel.ScoreCarry.visibleControl from SecurityProofs.Quantum.Figure5.ScoreCarryPartial
open private Frodo.Security.Figure5MeasuredMulti.Parallel.FullClock.visibleControl from SecurityProofs.Quantum.Figure5.MeasuredAdaptiveClockParametric

private theorem decap_identifies (C : MonitorSetup p u cap) (xs : List (Slot u cap))
    (j : Fin u) (ct : Figure5MeasuredCCA.Cipher p) :
    decapMonitor (W:=W) (n:=n) C xs j ct = FullClock.decapLocal (W:=W) (n:=n) C.analysis xs j ct := rfl

/-- Every non-public stage is definitionally agreed (including the full
joint decapsulation outcome). The only node premise is equality of the local
public records at the particular layer and frame list. -/
theorem monitor_eq_clock (C : MonitorSetup p u cap) (batch : Batch (W:=W) (n:=n) C)
    (ops : FullClock.PublicOps p W n) (bt : FullClock.BatchWitness ops C.analysis)
    (same : ∀ s xs, batch.op s xs = bt.node s xs)
    (P : Parallel.Program p W n u) (h : History p u cap) (xs : List (Slot u cap)) :
    monitor C batch P h xs = FullClock.monitorTree ops C.analysis bt P h xs := by
  induction P generalizing h xs with
  | done | abort => rfl
  | gate U k ih =>
    simp only [monitor,FullClock.monitorTree,ih]
  | layer s k ih =>
    simp only [monitor,FullClock.monitorTree,ih]
    exact congrArg (fun b : Transport.Local (Basis p W n) =>
      Transport.Tree.node b (fun _ => FullClock.monitorTree ops C.analysis bt k h xs)) (same s xs)
  | observe f k ih =>
    simp only [monitor,FullClock.monitorTree,ih]
    rfl
  | challenge j k ih =>
    by_cases room : (h.entries j).length < cap
    · simp only [monitor,FullClock.monitorTree,dite_eq_left room,MonitorSetup.clockInput]; exact ih _ _ _
    · simp only [monitor,FullClock.monitorTree,dite_eq_right room]
  | decap j ct k ih =>
    by_cases no : ct ∈ h.entries j
    · simp only [monitor,FullClock.monitorTree,ite_eq_left no]; exact ih none h xs
    · simp only [monitor,FullClock.monitorTree,ite_eq_right no,decap_identifies,ih]

end
end Frodo.Security.Figure5MeasuredMulti.Parallel.ScoreCarry

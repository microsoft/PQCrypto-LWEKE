import SecurityProofs.Quantum.Figure5.MeasuredBatchTransport
import SecurityProofs.Quantum.Figure5.SimAddressClock
import SecurityProofs.Quantum.Figure5.BatchAddressClock
import SecurityProofs.Quantum.AddressEnumeration
import SecurityProofs.Quantum.Figure5.ExpansionTransfer.SharedAdapters
import SecurityProofs.Quantum.Figure5.ExpansionTransfer.TerminalInspection

/-! Local exact evaluation of the checked Figure 5 clock stages in the
ordinary shared-table basis. No access to a challenge expansion seed. -/
namespace Frodo.Security.Figure5MeasuredMulti.Parallel.StoppedClock
open Frodo Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumDecapInstrument Sequence Aligned
open QuantumParallel.Shared QROM
open Figure5MeasuredCCA (liftGate liftPort rawFinal)
open Figure5SharedExpansion (RefTree K)
open Figure5BatchAddressClock (tagDeriv tagFinal)
open SimFactor.AddressRecovery (simStage simFinal simFinal_serialized label0 label1)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxRecDepth 8000
set_option synthInstance.maxSize 3400
set_option maxHeartbeats 700000
attribute [local instance] Figure5Profile.finitePub Figure5QuantumCPA.bodyFinite Figure5QuantumCPA.inputFinite
local instance (priority := 2100) clockDeriveEq (p : Profile) [o : LinearOrder (Derive p)] : DecidableEq (Derive p) := o.toDecidableEq
local instance (priority := 2000) clockDBFinite (D A : Type) [LinearOrder D] [Fintype D] [Fintype A] :
    Fintype (D → Option A) :=
  @Pi.instFintype D (fun _ => Option A) (fun a b => LinearOrder.toDecidableEq a b)
    inferInstance (fun _ => inferInstance)

variable {p : Profile} {W : Type} [Fintype W] [LinearOrder (Derive p)] {n : ℕ}
local notation "B" => Basis p W n
local notation "L" => Wire p W n
local notation "V" => K p L
local notation "R" => RefTree p L
local notation "C" => changeIso (X:=Derive p) (Y:=Pair p) (Z:=L)
open private QuantumMeasuredParallel.g1 QuantumMeasuredParallel.g2 QuantumMeasuredParallel.finalHash
  from SecurityProofs.Quantum.MeasuredParallel
open private Figure5MeasuredMulti.Parallel.workQuery from SecurityProofs.Quantum.Figure5.MeasuredBatchTransport
open private Figure5MeasuredCompiler.visibleGen from SecurityProofs.Quantum.Figure5.MeasuredCompileOps
open private Figure5SharedExpansion.accept_inspect from SecurityProofs.Quantum.Figure5.ExpansionTransfer.TerminalInspection

/-- The checked physical stage has both candidates on its one prepared ket;
it does not select a label by interspersing table reads with measurements. -/
def publicStage (s : Layer p W n) (g : G₁ p) (f : F p) : AddressClock.Stage B (Addr p) :=
  Figure5BatchAddressClock.wireStage (liftWork (X:=Derive p) (Y:=Pair p) (liftGate s.prepare))
    (batchIso g f s.active.toList) s.active.toList (fun x : B => x.1)

theorem public_slots (s : Layer p W n) (g : G₁ p) (f : F p) :
    (publicStage s g f).slots () = 2 * s.active.card := by
  unfold publicStage Figure5BatchAddressClock.wireStage
  rw [Figure5BatchAddressClock.batchStage_slots,Finset.length_toList]

def decapStage (pr : Ietf.Primitives) (r : Request p (Derive p)) : AddressClock.Stage B (Addr p) :=
  (simStage (Z:=L) pr r r.hashF).enumerate (spaceFinite (Derive p) (Pair p) L)

private def gGate (g : G₁ p) (j : Fin n) : Unitary L :=
  liftGate (p:=p) (fixedQuery (QuantumMeasuredParallel.g1 (p:=p) (W:=W) j) g)

private def fGate (f : F p) (j : Fin n) : Unitary L :=
  liftGate (p:=p) (fixedQuery (QuantumMeasuredParallel.finalHash (p:=p) (W:=W) j) f)

private def qPort (j : Fin n) : Port (Derive p) (Pair p) L :=
  liftPort (p:=p) (QuantumMeasuredParallel.g2 (p:=p) (W:=W) j)

/-- Ordinary typed lane, no inserted measurement or branch. -/
def lanePlain (g : G₁ p) (f : F p) (j : Fin n) (v : V) : V :=
  compute (X:=Derive p) (Y:=Pair p) (Z:=L) (fGate f j)
    (Sequence.query (X:=Derive p) (Y:=Pair p) (Z:=L) (qPort j)
      (compute (X:=Derive p) (Y:=Pair p) (Z:=L) (gGate g j) v))

def lanesPlain (g : G₁ p) (f : F p) : List (Fin n) → V → V
  | [],v => v
  | j::js,v => lanesPlain g f js (lanePlain g f j v)

def lanesTree (g : G₁ p) (f : F p) : List (Fin n) → R → R
  | [],t => t
  | j::js,t =>
    .control (.gate (gGate g j)) fun _ =>
    .control (.read (qPort j)) fun _ =>
    .control (.gate (fGate f j)) fun _ =>
      lanesTree g f js t

theorem lanes_run (pr : Ietf.Primitives) (g : G₁ p) (f : F p) (js : List (Fin n)) (t : R) (v : V) :
    Figure5SharedExpansion.run pr (lanesTree g f js t) v =
      Figure5SharedExpansion.run pr t (lanesPlain g f js v) := by
  induction js generalizing v with
  | nil => rfl
  | cons j js ih =>
    simpa only [lanesTree,lanesPlain,Figure5SharedExpansion.run,Fintype.sum_unique,
      Figure5SharedExpansion.Control.gate,Figure5SharedExpansion.Control.read,lanePlain] using ih (lanePlain g f j v)

theorem lanes_fits (g : G₁ p) (f : F p) (js : List (Fin n)) (t : R) (a d : ℕ)
    (room : js.length ≤ a) (next : Figure5SharedExpansion.Fits t (a-js.length) d) :
    Figure5SharedExpansion.Fits (lanesTree g f js t) a d := by
  induction js generalizing a with
  | nil => exact next
  | cons j js ih =>
    refine ⟨Nat.zero_le _,fun _ => ⟨?_,fun _ => ⟨Nat.zero_le _,fun _ => ?_⟩⟩⟩
    · change 1 ≤ a; simp at room; omega
    change Figure5SharedExpansion.Fits (lanesTree g f js t) (a-1) d
    apply ih (a-1) (by simp at room; omega)
    convert next using 1 <;> simp at room ⊢ <;> omega

theorem lane_change (g : G₁ p) (f : F p) (j : Fin n) (v : V) :
    lanePlain g f j (C v) = C (laneIso (W:=W) j g f v) := by
  unfold lanePlain laneIso Figure5MeasuredMulti.Parallel.workQuery gGate fGate qPort
  simp only [LinearIsometryEquiv.trans_apply,←liftWork_eq,lift_change,read_change_inv]

theorem lanes_change (g : G₁ p) (f : F p) (js : List (Fin n)) (v : V) :
    lanesPlain g f js (C v) = C (batchIso (W:=W) g f js v) := by
  induction js generalizing v with
  | nil => rfl
  | cons j js ih => simp only [lanesPlain,lane_change,ih,batchIso,LinearIsometryEquiv.trans_apply]

/-- The chosen public label is a visible function of the prepared state only;
the terminal Born event commutes with the table-only change of basis. -/
theorem visible_event_change (P : L → Prop) (v : V) :
    acceptMass (visibleMark (X:=Derive p) (Y:=Pair p) P) (C v) =
      acceptMass (visibleMark (X:=Derive p) (Y:=Pair p) P) v := by
  have aux (w : V) : acceptMass (visibleMark (X:=Derive p) (Y:=Pair p) P) w =
      ∑ z ∈ Finset.univ.filter P, ‖Measured.visible id w z‖^2 := by
    have shape : visibleMark (X:=Derive p) (Y:=Pair p) P = (Finset.univ.filter P) ×ˢ Finset.univ := by
      ext x; simp [visibleMark]
    rw [shape,QROM.acceptMass,Finset.sum_product]
    exact Finset.sum_congr rfl fun z _ =>
      (Figure5MeasuredCompiler.visibleGen (X:=Derive p) (Y:=Pair p) (Z:=L) w z).symm
  rw [aux,aux]
  apply Finset.sum_congr rfl; intro z _
  rw [changeIso_apply,←Figure5MeasuredCompiler.observe_change,←changeIso_apply,LinearIsometryEquiv.norm_map]

/-- The selected public clock branch stops immediately after the batch
prepare gate; in particular no lookup in the batch has yet run. -/
def publicStop (s : Layer p W n) (g : G₁ p) (f : F p) (marks : Finset (Addr p))
    (i : Fin ((publicStage s g f).slots ())) : R :=
  .control (.gate (liftGate s.prepare)) fun _ =>
    .done (Finset.univ.filter (fun b : B => AddressClock.accepts marks ((publicStage s g f).label () i b)))

theorem public_stop_eq (pr : Ietf.Primitives) (s : Layer p W n) (g : G₁ p) (f : F p)
    (marks : Finset (Addr p)) (i : Fin ((publicStage s g f).slots ())) (v : V) :
    Figure5SharedExpansion.run pr (publicStop s g f marks i) (C v) =
      AddressClock.labelMass marks ((publicStage s g f).label () i) ((publicStage s g f).prep.branch v ()) := by
  let P := fun w : L => AddressClock.accepts marks ((publicStage s g f).label () i (w,fun _ => none))
  have shape : Finset.univ.filter (fun b : B => AddressClock.accepts marks ((publicStage s g f).label () i b)) =
      visibleMark (X:=Derive p) (Y:=Pair p) P := by
    ext b; simp only [visibleMark,Finset.mem_filter,Finset.mem_univ,true_and]
    let gs := fun j (x : B) => Figure5BatchAddressClock.derivWire j x.1
    let fs := fun j (x : B) => Figure5BatchAddressClock.finalWire j x.1
    let ls := Figure5BatchAddressClock.labels s.active.toList gs fs
    let b' : B := (b.1, fun _ => none)
    change AddressClock.accepts marks (some (ls.get i b)) ↔ AddressClock.accepts marks (some (ls.get i b'))
    obtain ⟨j,_,hj⟩ := List.mem_flatMap.mp (List.get_mem ls i)
    simp only [List.mem_cons,List.not_mem_nil,or_false] at hj
    rcases hj with e | e
    · rw [e]
    · rw [e]
  simp only [publicStop,Figure5SharedExpansion.run,Fintype.sum_unique,Figure5SharedExpansion.Control.gate,
    AddressClock.labelMass,shape]
  rw [←liftWork_eq, lift_change,visible_event_change]
  rfl

/-- The already-prepared public address is observed once, terminally;
these are the exact event weights for every event, hence also singletons. -/
theorem public_stop_ordinary (pr : Ietf.Primitives) (s : Layer p W n) (g : G₁ p) (f : F p)
    (marks : Finset (Addr p)) (i : Fin ((publicStage s g f).slots ())) (v : V) :
    Figure5SharedExpansion.run pr (publicStop s g f marks i) v =
      @AddressClock.labelMass B (Addr p) (spaceFinite (Derive p) (Pair p) L) marks ((publicStage s g f).label () i)
        (compute (X:=Derive p) (Y:=Pair p) (Z:=L) (liftGate (p:=p) s.prepare) v) := by
  simp only [publicStop,Figure5SharedExpansion.run,Fintype.sum_unique,Figure5SharedExpansion.Control.gate,
    AddressClock.labelMass]

end
end Frodo.Security.Figure5MeasuredMulti.Parallel.StoppedClock

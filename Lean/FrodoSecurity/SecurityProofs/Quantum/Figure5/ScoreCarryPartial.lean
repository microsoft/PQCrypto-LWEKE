import SecurityProofs.Quantum.Figure5.MeasuredMultiProgrammed
import SecurityProofs.Quantum.Figure5.MeasuredMultiParallel
import SecurityProofs.Quantum.AlignedVisibleAcceptance
import SecurityProofs.Quantum.SimFactorLocal
import SecurityProofs.Quantum.TransportEnumeration

/-! Score transport through the actual adaptive measured controller, with the
public batch interpretation taken as one explicit `Batch.layerScore` hypothesis. -/
namespace Frodo.Security.Figure5MeasuredMulti.Parallel.ScoreCarry
open Frodo Games Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumDecapInstrument
open QROM QuantumDecapInstrument.Sequence QuantumDecapInstrument.Aligned
open Frodo.Security.Figure5MeasuredMulti.Parallel (Work Layer)
open QuantumParallel.Shared.Transport
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub Figure5QuantumCPA.inputFinite
set_option linter.unusedSectionVars false
set_option maxRecDepth 8000
set_option synthInstance.maxSize 3400
set_option maxHeartbeats 290000
variable {p : Profile} {W : Type} [Fintype W] [LinearOrder (Derive p)] {n u cap : ℕ}
local instance (priority := 2100) scoreDeriveEq (p : Profile) [o : LinearOrder (Derive p)] : DecidableEq (Derive p) := o.toDecidableEq

local instance (priority := 2000) monitorDBFinite (D A : Type) [LinearOrder D] [Fintype D] [Fintype A] :
    Fintype (D → Option A) :=
  @Pi.instFintype D (fun _ => Option A) (fun a b => LinearOrder.toDecidableEq a b)
    inferInstance (fun _ => inferInstance)

abbrev Wire (p : Profile) (W : Type) (n : ℕ) := Figure5MeasuredCCA.Work p (Parallel.Work p W n)
abbrev Basis (p : Profile) (W : Type) (n : ℕ) := Wire p W n × DB (Derive p) (Pair p)
local notation "B" => Basis p W n
local notation "V" => IssuanceState p (Parallel.Work p W n)
local notation "L" => Wire p W n
local notation "Prog" => Parallel.Program p W n u
local notation "trTree" => QuantumParallel.Shared.Transport.Tree B
local notation "trScore" => QuantumParallel.Shared.Transport.score
open Figure5MeasuredCCA (liftGate liftPort visibleEvent request rawFinal)

structure MonitorSetup (p : Profile) (u cap : ℕ) where
  pr : Ietf.Primitives
  cfg : Config p u cap
  core : CoreTape p u cap
  c : Slot u cap → Figure5MeasuredCCA.Cipher p
  out : KeyTape p u cap
  worlds : Bool → F p
  off : ∀ b a, (∀ i, (c i).1 ≠ a.1 ∨ (c i).2 ≠ a.2.1 ∨ (core i).2.2 ≠ a.2.2) → worlds b a = cfg.f a

def MonitorSetup.addrF (C : MonitorSetup p u cap) (i : Slot u cap) : Final p :=
  ((C.c i).1,(C.c i).2,(C.core i).2.2)

def MonitorSetup.cell (C : MonitorSetup p u cap) (i : Slot u cap) : Derive p × Pair p :=
  (coreAddress C.cfg C.core i,(C.core i).2)

def MonitorSetup.mD (C : MonitorSetup p u cap) : Finset (Derive p) := Finset.univ.image (fun i => (C.cell i).1)

def MonitorSetup.mF (C : MonitorSetup p u cap) : Finset (Final p) := Finset.univ.image C.addrF

def MonitorSetup.mRaw (C : MonitorSetup p u cap) : Finset (List Bool) :=
  C.mF.image (fun a => serialized p (.inr (.inr a)))

theorem MonitorSetup.offF (C : MonitorSetup p u cap) (b : Bool) (a : Final p) (off : a ∉ C.mF) :
    C.worlds b a=C.cfg.f a := by
  apply C.off b a
  intro i
  by_contra! eq
  apply off
  exact Finset.mem_image.mpr ⟨i,Finset.mem_univ _,Prod.ext eq.1 (Prod.ext eq.2.1 eq.2.2)⟩

theorem MonitorSetup.offRaw (C : MonitorSetup p u cap) (b : Bool) (x : List Bool) (off : x ∉ C.mRaw) :
    rawFinal p (C.worlds b) x=rawFinal p C.cfg.f x := by
  unfold rawFinal Function.extend
  split
  next present =>
    apply C.offF b present.choose
    intro mem
    exact off (Finset.mem_image.mpr ⟨present.choose,mem,present.choose_spec⟩)
  next => rfl

def MonitorSetup.frames (C : MonitorSetup p u cap) (xs : List (Slot u cap)) : List (Derive p × Pair p) := xs.map C.cell

theorem MonitorSetup.cover (C : MonitorSetup p u cap) (xs : List (Slot u cap)) :
    ∀ e ∈ C.frames xs, e.1 ∈ C.mD := by
  intro e mem
  obtain ⟨i,_,rfl⟩ := List.mem_map.mp mem
  exact Finset.mem_image.mpr ⟨i,Finset.mem_univ _,rfl⟩

private def visibleControl (lab : L → L) : QuantumParallel.Shared.Control B where
  Outcome := L
  finite := inferInstance
  branch := Measured.visible (X:=Derive p) (Y:=Pair p) (Z:=L) lab
  sub := Measured.visible_sub (X:=Derive p) (Y:=Pair p) (Z:=L) lab
  total := Measured.visible_total (X:=Derive p) (Y:=Pair p) (Z:=L) lab

/-- Exact shared local decapsulation node. `enumerate` only transports
proofs to the finite-pi enumeration used by the public-port compiler. -/
def decapMonitor (C : MonitorSetup p u cap) (xs : List (Slot u cap))
    (j : Fin u) (ct : Figure5MeasuredCCA.Cipher p) : Local B :=
  (SimFactor.decapLocal (Z:=L) (fun _ => C.frames xs) (C.frames xs) (fun _ _ h => h)
    C.pr (request (C.cfg.receiver j) ct) (fun b => rawFinal p (C.worlds b))
    (rawFinal p C.cfg.f) C.mRaw C.offRaw).enumerate (spaceFinite (Derive p) (Pair p) L)

open private Figure5MeasuredMulti.record_mono from SecurityProofs.Quantum.Figure5.MeasuredMultiSource
open private Figure5QuantumCPA.mean_pure from SecurityProofs.Quantum.Figure5.QuantumRecovery
open Figure5MeasuredCompiler (observe_change observe_frame)

def carry (C : MonitorSetup p u cap) (xs : List (Slot u cap)) (v : V) : V :=
  changeIso (X:=Derive p) (Y:=Pair p) (Z:=L) (frameIso (X:=Derive p) (Y:=Pair p) (Z:=L) (C.frames xs) v)

theorem carry_gate (C : MonitorSetup p u cap) (xs : List (Slot u cap)) (U : Unitary L) (v : V) :
    carry (W:=W) (n:=n) C xs (liftWork (X:=Derive p) (Y:=Pair p) (Z:=L) U v)=compute U (carry (W:=W) (n:=n) C xs v) := by
  unfold carry
  rw [←lift_frames,←lift_change,liftWork_eq]

private theorem visible_frames (lab : L → L) (o : L) (xs : List (Derive p × Pair p)) (v : V) :
    Measured.visible (X:=Derive p) (Y:=Pair p) (Z:=L) lab (MultiFrame.frames (Z:=L) xs v) o = MultiFrame.frames (Z:=L) xs (Measured.visible (X:=Derive p) (Y:=Pair p) (Z:=L) lab v o) := by
  induction xs with
  | nil => rfl
  | cons e es ih => simp only [MultiFrame.frames_cons,observe_frame,ih]

theorem carry_observe (C : MonitorSetup p u cap) (xs : List (Slot u cap)) (lab : L → L) (v : V) (o : L) :
    carry (W:=W) (n:=n) C xs (Measured.visible (X:=Derive p) (Y:=Pair p) (Z:=L) lab v o) = Measured.visible (X:=Derive p) (Y:=Pair p) (Z:=L) lab (carry (W:=W) (n:=n) C xs v) o := by
  simp only [carry,frameIso_apply,changeIso_apply,←visible_frames,observe_change]

theorem carry_decap (C : MonitorSetup p u cap) (xs : List (Slot u cap)) (j : Fin u)
    (ct : Figure5MeasuredCCA.Cipher p) (b : Bool) (safe : ∀ e ∈ C.frames xs,
      e.2 ∉ targetFiber C.pr (request (C.cfg.receiver j) ct) e.1) (v : V) (o : Option (Derive p) × Field p) :
    carry (W:=W) (n:=n) C xs ((decapMonitor (W:=W) (n:=n) C xs j ct).world b v o) =
      Measured.branch .sim C.pr (request ({C.cfg with f := C.worlds b}.receiver j) ct) (carry (W:=W) (n:=n) C xs v) o.1 o.2 := by
  have eq := SimFactor.decapLocal_world (Z:=L) (fun _ => C.frames xs) (C.frames xs) (fun _ _ h => h)
    C.pr (request (C.cfg.receiver j) ct) (fun b => rawFinal p (C.worlds b)) (rawFinal p C.cfg.f) C.mRaw
    C.offRaw b safe v o.1 o.2
  change (decapMonitor (W:=W) (n:=n) C xs j ct).world b v o = _ at eq
  rw [eq]
  simp only [carry,frameIso_apply,changeIso_apply,LinearIsometryEquiv.apply_symm_apply,
    CrossUserFrame.compressedBranch,Figure5MeasuredCompiler.change_twice_ket]
  rfl

def Recorded (h : History p u cap) (xs : List (Slot u cap)) : Prop :=
  ∀ i ∈ xs, i.2.val < (h.entries i.1).length

private theorem recorded_next (h : History p u cap) (xs : List (Slot u cap)) (ok : Recorded h xs)
    (j : Fin u) (ct : Figure5MeasuredCCA.Cipher p) (room : (h.entries j).length < cap) :
    Recorded (h.record j ct room) ((j,⟨(h.entries j).length,room⟩)::xs) := by
  intro i mem
  rcases List.mem_cons.mp mem with rfl | prior
  · simp only [Hist.record_self,List.length_cons]; exact Nat.lt_succ_self _
  · exact (ok i prior).trans_le (Figure5MeasuredMulti.record_mono h j i.1 ct room)

/-- The only abstract edge: a public batch and its equality at the actual
serialized evaluator, uniformly over the parallel continuation. -/
structure Batch (C : MonitorSetup p u cap) where
  op : Layer p W n → List (Slot u cap) → Local B
  layerScore : ∀ (s : Layer p W n) (xs : List (Slot u cap)) (b : Bool) (k : Prog)
      (h : History p u cap) (v : V),
    (∑ o : (op s xs).Out, framedScore true C.pr {C.cfg with f := C.worlds b} C.core C.c C.out
        (Parallel.compile k) h (carry (W:=W) (n:=n) C xs ((op s xs).world b v o))) =
      framedScore true C.pr {C.cfg with f := C.worlds b} C.core C.c C.out
        (Parallel.compile (.layer s k)) h (carry (W:=W) (n:=n) C xs v)

/-- A shared aligned transport tree, exposing only legal issuance and public
key outcomes. Proofs of equal-world transitions are local to its nodes. -/
def monitor (C : MonitorSetup p u cap) (batch : Batch (W:=W) (n:=n) C) : Prog → History p u cap → List (Slot u cap) → QuantumParallel.Shared.Transport.Tree B
  | .done E,_,_ => .done (visibleEvent (p:=p) E)
  | .abort,_,_ => .done ∅
  | .gate U k,h,xs => .node (common (Instrument.ofUnitary (liftWork (X:=Derive p) (Y:=Pair p) (Z:=L) (liftGate (p:=p) U)))
      (Instrument.ofUnitary_total _)) (fun _ => monitor C batch k h xs)
  | .layer s k,h,xs => .node (batch.op s xs)
      (fun _ => monitor C batch k h xs)
  | .observe L₀ k,h,xs => .node (common (Instrument.ofControl (visibleControl (fun w : L => (none,L₀ w.2))))
      (Instrument.ofControl_total _)) (fun o => monitor C batch (k o.2) h xs)
  | .challenge j k,h,xs =>
    if room : (h.entries j).length < cap then
      let i : Slot u cap := (j,⟨(h.entries j).length,room⟩)
      monitor C batch (k (C.c i,C.out i)) (h.record j (C.c i) room) (i::xs)
    else .done ∅
  | .decap j ct k,h,xs =>
    if ct ∈ h.entries j then monitor C batch (k none) h xs
    else .node (decapMonitor C xs j ct) (fun o => monitor C batch (k (some o.2)) h xs)

section FreshFrame
variable {X Y Z : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z]
local notation "K" => Ket X Y Z
local notation "D" => Figure5MeasuredCompiler.changeDB (X:=X) (Y:=Y) (Z:=Z)
local notation "F" => frameIso (X:=X) (Y:=Y) (Z:=Z)

theorem stack_issue (a : X) (y : Y) (xs : List (X × Y)) (v : K) :
    D (QuantumChallengeCell.frame (Z:=Z) a y (D (D (F xs v)))) = D (F ((a,y)::xs) v) := by
  simp only [Figure5MeasuredCompiler.change_twice_ket (X:=X) (Y:=Y) (Z:=Z),frameIso_apply (X:=X) (Y:=Y) (Z:=Z),MultiFrame.frames_cons]

end FreshFrame


set_option maxHeartbeats 0 in
private theorem carry_accept (C : MonitorSetup p u cap) (xs : List (Slot u cap))
    (E : Finset (Parallel.Work p W n)) (v : V) :
    QROM.acceptMass (visibleMark (X:=Derive p) (Y:=Pair p) (fun w : L => w.2 ∈ E))
        (carry (W:=W) (n:=n) C xs v) =
      QROM.acceptMass (visibleMark (X:=Derive p) (Y:=Pair p) (fun w : L => w.2 ∈ E)) v := by
  have mass := accept_carry (X:=Derive p) (Y:=Pair p) (Z:=L) (fun w : L => w.2 ∈ E) (C.frames xs) v
  simp only [carry,changeIso_apply,frameIso_apply,QROM.acceptMass] at mass ⊢
  exact mass

section Issue
variable {U : Type} [Fintype U]
local notation "LU" => Figure5MeasuredCCA.Work p U
local notation "VU" => IssuanceState p U
local notation "CU" => changeIso (X:=Derive p) (Y:=Pair p) (Z:=LU)
local notation "FU" => frameIso (X:=Derive p) (Y:=Pair p) (Z:=LU)

theorem frameOrd_stack (a : Derive p) (y : Pair p) (xs : List (Derive p × Pair p)) (v : VU) :
    frameOrd a y (CU (FU xs v)) = CU (FU ((a,y)::xs) v) := by
  exact stack_issue (X:=Derive p) (Y:=Pair p) (Z:=LU) a y xs v
end Issue

set_option maxHeartbeats 0 in
private theorem carry_issue (C : MonitorSetup p u cap) (i : Slot u cap) (xs : List (Slot u cap)) (v : V) :
    frameOrd (coreAddress C.cfg C.core i) (C.core i).2 (carry (W:=W) (n:=n) C xs v) =
      carry (W:=W) (n:=n) C (i::xs) v := by
  have eq := frameOrd_stack (p:=p) (U:=Parallel.Work p W n) (coreAddress C.cfg C.core i) (C.core i).2 (C.frames xs) v
  simp only [carry,MonitorSetup.frames,List.map_cons,MonitorSetup.cell,changeIso_apply,frameIso_apply] at eq ⊢
  exact eq

private theorem visibleEvent_eq (E : Finset (Parallel.Work p W n)) :
    (visibleEvent (p:=p) E : Finset B) =
      visibleMark (X:=Derive p) (Y:=Pair p) (Z:=L) (fun w : L => w.2 ∈ E) := by
  apply Finset.ext
  intro x
  simp only [visibleEvent,visibleMark,Finset.mem_filter,Finset.mem_univ,true_and]

/-- Equality of the monitored world's ordinary score to the actual framed
Figure 5 interpreter. The only safety premise is injectivity of receiver
digests; it does not exclude cross-user queries of a challenge ciphertext.
The caller-visible outputs are honest PKE bodies; replacing those bodies in
the reference tester requires no corresponding world identity. -/
theorem monitor_score (C : MonitorSetup p u cap) (batch : Batch (W:=W) (n:=n) C) (trueCT : C.c = coreCipher C.pr C.cfg.keys C.core)
    (good : Function.Injective (fun i => C.cfg.g (C.cfg.keys i).1))
    (P : Prog) (h : History p u cap) (xs : List (Slot u cap))
    (hist : HistoryContains C.c h) (recorded : Recorded h xs) (b : Bool) (v : V) :
    QuantumParallel.Shared.Transport.score b (monitor C batch P h xs) v =
      framedScore true C.pr {C.cfg with f := C.worlds b} C.core C.c C.out
        (Parallel.compile P) h (carry (W:=W) (n:=n) C xs v) := by
  induction P generalizing h xs v with
  | done E =>
    simp only [monitor,QuantumParallel.Shared.Transport.score,framedScore,Parallel.compile,tapeRun]
    rw [visibleEvent_eq (p:=p) (W:=W) (n:=n) E]
    exact (carry_accept (W:=W) (n:=n) C xs E v).symm
  | abort => simp only [monitor,QuantumParallel.Shared.Transport.score,framedScore,Parallel.compile,tapeRun,QROM.acceptMass,Finset.sum_empty]
  | gate U k ih =>
    simp only [monitor,QuantumParallel.Shared.Transport.score,common,Instrument.ofUnitary,Fintype.sum_unique,
      framedScore,Parallel.compile,tapeRun]
    rw [ih h xs hist recorded _,carry_gate]
    rfl
  | layer s k ih =>
    rw [monitor, QuantumParallel.Shared.Transport.score]
    calc
      _ = ∑ o : (batch.op s xs).Out, framedScore true C.pr {C.cfg with f := C.worlds b} C.core C.c C.out
          (Parallel.compile k) h (carry (W:=W) (n:=n) C xs ((batch.op s xs).world b v o)) :=
        Finset.sum_congr rfl (fun o _ => ih h xs hist recorded _)
      _ = _ := batch.layerScore s xs b k h v
  | observe lab k ih =>
    simp only [monitor,QuantumParallel.Shared.Transport.score,framedScore,Parallel.compile,tapeRun,
      common,Instrument.ofControl,visibleControl]
    apply Finset.sum_congr rfl; intro o _
    rw [ih o.2 h xs hist recorded _,carry_observe]
    rfl
  | challenge j k ih =>
    by_cases room : (h.entries j).length < cap
    · simp only [monitor,framedScore,Parallel.compile,tapeRun,dite_eq_left room,pureTape,Figure5QuantumCPA.mean_pure,
        fixedIssuer,ite_true]
      let i : Slot u cap := (j,⟨(h.entries j).length,room⟩)
      rw [ih (C.c i,C.out i) _ (i::xs) (historyContains_record C.c h hist j room)
        (recorded_next h xs recorded j (C.c i) room) v,←carry_issue]
      rfl
    · simp only [monitor,framedScore,Parallel.compile,tapeRun,dite_eq_right room,QuantumParallel.Shared.Transport.score,
        QROM.acceptMass,Finset.sum_empty]
  | decap j ct k ih =>
    by_cases refused : ct ∈ h.entries j
    · simp only [monitor,framedScore,Parallel.compile,tapeRun,ite_eq_left refused]
      exact ih none h xs hist recorded v
    · simp only [monitor,framedScore,Parallel.compile,tapeRun,ite_eq_right refused,QuantumParallel.Shared.Transport.score]
      have safe : ∀ e ∈ C.frames xs, e.2 ∉ targetFiber C.pr (request (C.cfg.receiver j) ct) e.1 := by
        intro e he
        obtain ⟨i,hi,rfl⟩ := List.mem_map.mp he
        exact installed_answer_safe C.pr C.cfg C.core good h (trueCT ▸ hist) j ct refused i (recorded i hi)
      apply Finset.sum_congr rfl; intro o _
      change Option (Derive p) × Field p at o
      rw [ih (some o.2) h xs hist recorded _,carry_decap (W:=W) (n:=n) C xs j ct b safe v o]
      rfl

end
end Frodo.Security.Figure5MeasuredMulti.Parallel.ScoreCarry

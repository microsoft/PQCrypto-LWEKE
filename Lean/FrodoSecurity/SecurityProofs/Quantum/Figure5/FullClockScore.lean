import SecurityProofs.Quantum.Figure5.FullClockCompiler
import SecurityProofs.Quantum.Figure5.DecapClockStage

/-! Exact agreement with the audited parametric `FullClock.clockTree`. -/
namespace Frodo.Security.Figure5MeasuredMulti.Parallel.StoppedClock
open Frodo Games Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumDecapInstrument Sequence Aligned
open QuantumParallel.Shared QROM
open Figure5MeasuredCCA (liftGate rawFinal request)
open Figure5MeasuredCompiler (changeDB change_twice_ket)
open Figure5SharedExpansion (RefTree K)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxRecDepth 8000
set_option synthInstance.maxSize 3400
set_option maxHeartbeats 800000
attribute [local instance] Figure5Profile.finitePub Figure5QuantumCPA.bodyFinite Figure5QuantumCPA.inputFinite
local instance (priority := 2100) scoreDeriveEq (p : Profile) [o : LinearOrder (Derive p)] : DecidableEq (Derive p) := o.toDecidableEq
local instance (priority := 2000) scoreDBFinite (D A : Type) [LinearOrder D] [Fintype D] [Fintype A] :
    Fintype (D → Option A) :=
  @Pi.instFintype D (fun _ => Option A) (fun a b => LinearOrder.toDecidableEq a b)
    inferInstance (fun _ => inferInstance)
open private FullClock.unitaryControl FullClock.visibleControl
  from SecurityProofs.Quantum.Figure5.MeasuredAdaptiveClockParametric

variable {p : Profile} {W : Type} [Fintype W] [LinearOrder (Derive p)] {n u cap : ℕ}
local notation "B" => Basis p W n
local notation "L" => Wire p W n
local notation "V" => K p L
local notation "R" => RefTree p L
local notation "Pgm" => Program p W n u
local notation "C" => changeIso (X:=Derive p) (Y:=Pair p) (Z:=L)
local notation "J" => spaceFinite (Derive p) (Pair p) L

private theorem run_stop_erase {Z : Type} [Fintype Z] (pr : Ietf.Primitives) (r : Request p (Derive p))
    (mark : Finset (Addr p)) (no yes : Field p) (i : Fin 2) (v : K p Z) :
    Figure5SharedExpansion.run pr (DecapBridge.stop (Measured.eraseSecret r) mark no yes i) v =
      Figure5SharedExpansion.run pr (DecapBridge.stop r mark no yes i) v := by
  unfold DecapBridge.stop
  split <;> cases r <;> rfl

private theorem clock_control {I A : Type} [Fintype I] [Fintype A]
    (c : QuantumParallel.Shared.Control I) (t : c.Outcome → AddressClock.Tree I A)
    (mark : Finset A) (v : State I) (i : ℕ) :
    AddressClock.clockEvent mark (.node (AddressClock.controlStage c) t) v i =
      ∑ o, AddressClock.clockEvent mark (t o) (c.branch v o) i := by
  unfold AddressClock.clockEvent
  change (∑ x : Unit, if hit : i < 0 then _ else ∑ o, AddressClock.clockEvent mark (t o) (c.branch v o) (i-0)) = _
  simp only [Nat.not_lt_zero,dite_false,Nat.sub_zero,Fintype.sum_unique]
  apply Finset.sum_congr rfl; intro o _
  rw [AddressClock.clockEvent.eq_def]

private theorem clock_public {I A : Type} [Fintype I] [Fintype A]
    (g f : Unitary I) (ls : List (I → A)) (t : AddressClock.Tree I A)
    (mark : Finset A) (v : State I) (i : ℕ) :
    AddressClock.clockEvent mark (.node (AddressClock.publicStage g f ls) (fun _ => t)) v i =
      if h : i < ls.length then AddressClock.labelMass mark (fun x => some (ls.get ⟨i,h⟩ x)) (g v)
      else AddressClock.clockEvent mark t (f (g v)) (i-ls.length) := by
  rw [AddressClock.clockEvent]
  change (∑ _x : Unit, if hit : i < ls.length then AddressClock.labelMass mark
    (fun x => some (ls.get ⟨i,hit⟩ x)) (g v) else ∑ _y : Unit,
    AddressClock.clockEvent mark t (f (g v)) (i-ls.length)) = _
  simp only [Fintype.sum_unique]

private theorem layer_hit (A : Published p u cap) (mark : Finset (Addr p)) (no yes : Field p)
    (s : Layer p W n) (t : Pgm) (h : History p u cap) (i : ℕ)
    (hit : i < (publicStage s A.g A.f).slots ()) :
    compile A mark no yes (.layer s t) h i = publicStop s A.g A.f mark ⟨i,hit⟩ := by
  simp only [compile,dite_eq_left hit]

private theorem layer_skip (A : Published p u cap) (mark : Finset (Addr p)) (no yes : Field p)
    (s : Layer p W n) (t : Pgm) (h : History p u cap) (i : ℕ)
    (miss : ¬ i < (publicStage s A.g A.f).slots ()) :
    compile A mark no yes (.layer s t) h i = .control (.gate (liftGate (p:=p) s.prepare))
      (fun _ => lanesTree A.g A.f s.active.toList
        (compile A mark no yes t h (i-(publicStage s A.g A.f).slots ()))) := by
  simp only [compile,dite_eq_right miss]

/-- Every adaptive branch has the exact stopped-event acceptance score on the
same shared oracle. FullClock does not take marks; the tester uses them only
inside the terminal measurement. -/
theorem compile_score (O : FullClock.ClockInput p u cap) (mark : Finset (Addr p))
    (no yes : Field p) (neq : no ≠ yes) (P : Pgm) (h : History p u cap) (i : ℕ) (v : V) :
    Figure5SharedExpansion.run O.pr (compile (fromClock O) mark no yes P h i) (C v) =
      AddressClock.clockEvent mark (FullClock.clockTree (publicOps (W:=W)) O P h) v i := by
  induction P generalizing h i v with
  | done | abort => simp [compile,Figure5SharedExpansion.run,AddressClock.clockEvent,FullClock.clockTree,QROM.acceptMass]
  | gate U t ih =>
    simp only [compile,FullClock.clockTree,Figure5SharedExpansion.run,Fintype.sum_unique,Figure5SharedExpansion.Control.gate]
    let U₀ := liftWork (X:=Derive p) (Y:=Pair p) (liftGate (p:=p) U)
    let tail := FullClock.clockTree (publicOps (W:=W)) O t h
    rw [←liftWork_eq,lift_change]
    have ev := clock_control (I:=B) (FullClock.unitaryControl U₀) (fun _ => tail) mark v i
    have hstep : AddressClock.clockEvent mark (.node (AddressClock.controlStage (FullClock.unitaryControl U₀))
        (fun _ => tail)) v i = AddressClock.clockEvent mark tail (U₀ v) i := by
      change _ = (∑ _o : Unit, AddressClock.clockEvent mark tail (U₀ v) i) at ev
      rw [Fintype.sum_unique] at ev
      exact ev
    exact (ih h i (U₀ v)).trans hstep.symm
  | observe lab t ih =>
    let L₀ : L → L := fun w => (none,lab w.2)
    simp only [compile,FullClock.clockTree,Figure5SharedExpansion.run,Figure5SharedExpansion.Control.observe,
      AddressClock.clockEvent,FullClock.visibleControl,AddressClock.controlStage,Fintype.sum_unique,Nat.not_lt_zero,dite_false,Nat.sub_zero]
    apply Finset.sum_congr rfl; intro o _
    change Figure5SharedExpansion.run O.pr (compile (fromClock O) mark no yes (t o.2) h i) (Measured.visible L₀ (C v) o) = _
    rw [changeIso_apply,←Figure5MeasuredCompiler.observe_change,←changeIso_apply]
    exact ih o.2 h i (Measured.visible L₀ v o)
  | challenge j t ih =>
    by_cases room : (h.entries j).length < cap
    · simp only [compile,FullClock.clockTree,dite_eq_left room,fromClock]; exact ih _ _ _ _
    · simp [compile,FullClock.clockTree,dite_eq_right room,Figure5SharedExpansion.run,AddressClock.clockEvent,QROM.acceptMass]
  | layer s t ih =>
    let a := publicStage (W:=W) s O.cfg.g O.cfg.f
    let g := liftWork (X:=Derive p) (Y:=Pair p) (liftGate (p:=p) s.prepare)
    let f := batchIso (W:=W) O.cfg.g O.cfg.f s.active.toList
    let tail := FullClock.clockTree (publicOps (W:=W)) O t h
    have ev : AddressClock.clockEvent mark (.node a (fun _ => tail)) v i =
        if hit : i < a.slots () then AddressClock.labelMass mark (a.label () ⟨i,hit⟩) (g v)
        else AddressClock.clockEvent mark tail (f (g v)) (i-a.slots ()) :=
      clock_public g f (Figure5BatchAddressClock.labels s.active.toList
        (fun j (x : B) => Figure5BatchAddressClock.derivWire j x.1)
        (fun j (x : B) => Figure5BatchAddressClock.finalWire j x.1)) tail mark v i
    rw [FullClock.clockTree,publicStage_fromClock,ev]
    by_cases hit : i < a.slots ()
    · have e := layer_hit (fromClock O) mark no yes s t h i hit
      rw [e,dite_eq_left hit]
      exact public_stop_eq O.pr s O.cfg.g O.cfg.f mark ⟨i,hit⟩ v
    · have e := layer_skip (fromClock O) mark no yes s t h i hit
      rw [e,dite_eq_right hit]
      simp only [Figure5SharedExpansion.run,Figure5SharedExpansion.Control.gate]
      rw [lanes_run,←liftWork_eq,lift_change,lanes_change]
      change (∑ _ : Unit, Figure5SharedExpansion.run O.pr
        (compile (fromClock O) mark no yes t h (i-a.slots ())) (C (f (g v)))) = _
      rw [Fintype.sum_unique]
      exact ih h (i-a.slots ()) (f (g v))
  | decap j ct t ih =>
    let r := request (O.cfg.receiver j) ct
    let a := DecapBridge.stage (Z:=L) O.pr r J
    by_cases refuse : ct ∈ h.entries j
    · simp only [compile,FullClock.clockTree,ite_eq_left refuse]; exact ih none h i v
    · simp only [compile,FullClock.clockTree,ite_eq_right refuse,AddressClock.clockEvent,request_fromClock]
      change _ = ∑ x : Option (Derive p), (if hit : i<2 then
        @AddressClock.labelMass B (Addr p) J mark (a.label x ⟨i,hit⟩) (a.prep.branch v x)
        else ∑ k : Field p, AddressClock.clockEvent mark (FullClock.clockTree (publicOps (W:=W)) O (t (some k)) h)
          (a.ordinary x (a.prep.branch v x) k) (i-2))
      by_cases hit : i < 2
      · simp only [dite_eq_left hit,run_stop_erase,changeIso_apply]
        exact DecapBridge.stage_stop O.pr r J mark no yes neq ⟨i,hit⟩ v
      · simp only [dite_eq_right hit,Figure5SharedExpansion.run_decap_exact,Fintype.sum_prod_type,Measured.sim_branch_erase]
        apply Finset.sum_congr rfl; intro x _
        apply Finset.sum_congr rfl; intro k _
        rw [changeIso_apply,←DecapBridge.stage_continue O.pr r J v x k,←changeIso_apply]
        exact ih (some k) h (i-2) (a.ordinary x (a.prep.branch v x) k)

/-- The independently audited finite-occurrence theorem applies to the
compiled tester without charging extra positions or conditioning on reach. -/
theorem compile_occurrences (O : FullClock.ClockInput p u cap) (mark : Finset (Addr p))
    (no yes : Field p) (neq : no ≠ yes) (P : Pgm)
    (D Q d : ℕ) (fit : Parallel.Fits P D Q d) (h : History p u cap) (v : V) :
    (∑ i : Fin (2*Q+2*d), Figure5SharedExpansion.run O.pr (compile (fromClock O) mark no yes P h i.val) (C v)) =
      AddressClock.addressMass mark (FullClock.clockTree (publicOps (W:=W)) O P h) v := by
  simp_rw [compile_score O mark no yes neq P h]
  exact AddressClock.clock_sum mark _ v _ (FullClock.clock_fits (publicOps (W:=W)) O P D Q d fit h)

end
end Frodo.Security.Figure5MeasuredMulti.Parallel.StoppedClock

import SecurityProofs.Quantum.Figure5.StoppedClockPublic
import SecurityProofs.Quantum.Figure5.DecapClockBridge
import SecurityProofs.Quantum.Figure5.MeasuredAdaptiveClockParametric
import SecurityProofs.Quantum.Figure5.ExpansionTransfer.SharedTransfer

/-! Concrete tester syntax for the independently checked `FullClock` stages. -/
namespace Frodo.Security.Figure5MeasuredMulti.Parallel.StoppedClock
open Frodo Games Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumDecapInstrument Sequence Aligned
open QuantumParallel.Shared QROM
open Figure5MeasuredCCA (liftGate rawFinal)
open Figure5SharedExpansion (RefTree K)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxRecDepth 8000
set_option synthInstance.maxSize 3400
set_option maxHeartbeats 500000
attribute [local instance] Figure5Profile.finitePub Figure5QuantumCPA.bodyFinite Figure5QuantumCPA.inputFinite
local instance (priority := 2100) compilerDeriveEq (p : Profile) [o : LinearOrder (Derive p)] : DecidableEq (Derive p) := o.toDecidableEq
local instance (priority := 2000) compilerDBFinite (D A : Type) [LinearOrder D] [Fintype D] [Fintype A] :
    Fintype (D → Option A) :=
  @Pi.instFintype D (fun _ => Option A) (fun a b => LinearOrder.toDecidableEq a b)
    inferInstance (fun _ => inferInstance)

variable {p : Profile} {W : Type} [Fintype W] [LinearOrder (Derive p)] {n u cap : ℕ}
local notation "B" => Basis p W n
local notation "L" => Wire p W n
local notation "V" => K p L
local notation "R" => RefTree p L
local notation "Pgm" => Program p W n u

structure Published (p : Profile) (u cap : ℕ) where
  pub : Fin u → Pub p
  fallback : Fin u → Field p
  cipher : Slot u cap → Figure5MeasuredCCA.Cipher p
  candidate : KeyTape p u cap
  g : G₁ p
  f : F p

def Published.request (A : Published p u cap) (j : Fin u) (ct : Figure5MeasuredCCA.Cipher p) : Request p (Derive p) :=
  wireRequest p (A.pub j) (fun _ _ => 0) (A.g (A.pub j)) (A.fallback j) ct (rawFinal p A.f)

def fromClock (O : FullClock.ClockInput p u cap) : Published p u cap :=
  ⟨O.cfg.pubs,fun i => (O.cfg.keys i).2.2,O.ct,O.out,O.cfg.g,O.cfg.f⟩

theorem request_fromClock (O : FullClock.ClockInput p u cap) (j : Fin u) (ct : Figure5MeasuredCCA.Cipher p) :
    (fromClock O).request j ct = Measured.eraseSecret (Figure5MeasuredCCA.request (O.cfg.receiver j) ct) := rfl

/-- Use the already-audited ordinary batch operations. No monitor witness or
coherent-world transport is asserted by this constructor. -/
def publicOps : FullClock.PublicOps p W n where
  prepare s := liftWork (X:=Derive p) (Y:=Pair p) (liftGate (p:=p) s.prepare)
  prepare_eq _ := rfl
  ordinary s g f := batchIso g f s.active.toList

theorem publicStage_fromClock (O : FullClock.ClockInput p u cap) (s : Layer p W n) :
    FullClock.publicStage (publicOps (W:=W)) O s = publicStage s O.cfg.g O.cfg.f := rfl

/-- Compile a single externally selected physical clock index. The tester
has only public challenge tapes, a stop-event mark set, and ordinary G1/F. -/
def compile (A : Published p u cap) (mark : Finset (Addr p)) (no yes : Field p) :
    Pgm → History p u cap → ℕ → R
  | .done _,_,_ | .abort,_,_ => .done ∅
  | .gate U t,h,i => .control (.gate (liftGate (p:=p) U)) fun _ => compile A mark no yes t h i
  | .layer s t,h,i =>
    if stop : i < (publicStage s A.g A.f).slots () then publicStop s A.g A.f mark ⟨i,stop⟩
    else .control (.gate (liftGate (p:=p) s.prepare)) fun _ => lanesTree A.g A.f s.active.toList
      (compile A mark no yes t h (i-(publicStage s A.g A.f).slots ()))
  | .observe lab t,h,i => .control (.observe (fun w : L => (none,lab w.2))) fun o =>
    compile A mark no yes (t o.2) h i
  | .challenge j t,h,i =>
    if room : (h.entries j).length < cap then
      let e : Slot u cap := (j,⟨(h.entries j).length,room⟩)
      compile A mark no yes (t (A.cipher e,A.candidate e)) (h.record j (A.cipher e) room) i
    else .done ∅
  | .decap j ct t,h,i =>
    if ct ∈ h.entries j then compile A mark no yes (t none) h i
    else
      let r := A.request j ct
      if stop : i < 2 then DecapBridge.stop r mark no yes ⟨i,stop⟩
      else .decap r (fun k => compile A mark no yes (t (some k)) h (i-2))

private theorem ref_mono {t : R} {a d a' d' : ℕ} (fit : Figure5SharedExpansion.Fits t a d)
    (ha : a ≤ a') (hd : d ≤ d') : Figure5SharedExpansion.Fits t a' d' := by
  induction t generalizing a d a' d' with
  | done => trivial
  | inspect => exact ⟨fit.1.trans_le ha,fit.2.trans_le hd⟩
  | control c t ih => exact ⟨fit.1.trans ha,fun o => ih o (fit.2 o) (Nat.sub_le_sub_right ha _) hd⟩
  | decap r t ih => exact ⟨fit.1.trans_le ha,fit.2.1.trans_le hd,fun k =>
      ih k (fit.2.2 k) (Nat.sub_le_sub_right ha _) (Nat.sub_le_sub_right hd _)⟩

/-- Occupancy counts one touch per visited public lane or applied decap; the
clock test itself adds no touch when it stops at a prepared public address. -/
theorem compile_fits (A : Published p u cap) (mark : Finset (Addr p)) (no yes : Field p)
    (P : Pgm) (D Q d : ℕ) (fit : Parallel.Fits P D Q d) (h : History p u cap) (i : ℕ) :
    Figure5SharedExpansion.Fits (compile A mark no yes P h i) (Q+d) d := by
  induction P generalizing D Q d h i with
  | done | abort => trivial
  | gate U t ih => exact ⟨Nat.zero_le _,fun _ => ih D Q d fit h i⟩
  | observe lab t ih => exact ⟨Nat.zero_le _, fun o => ih o.2 D Q d (fit _) h i⟩
  | challenge j t ih =>
    by_cases room : (h.entries j).length < cap
    · simp only [compile,dite_eq_left room]; exact ih _ D Q d (fit _) _ i
    · simp only [compile,dite_eq_right room,Figure5SharedExpansion.Fits]
  | layer s t ih =>
    by_cases stop : i < (publicStage s A.g A.f).slots ()
    · simp only [compile,dite_eq_left stop,publicStop]; exact ⟨Nat.zero_le _,fun _ => trivial⟩
    · simp only [compile,dite_eq_right stop]
      refine ⟨Nat.zero_le _,fun _ => ?_⟩
      have cap₀ : s.active.toList.length ≤ Q := by simpa only [Finset.length_toList] using fit.2.1
      apply lanes_fits A.g A.f _ _ (Q+d) d (cap₀.trans (Nat.le_add_right Q d))
      have hh : Q+d-s.active.toList.length = Q-s.active.card+d := by rw [Finset.length_toList]; have := fit.2.1; omega
      rw [hh]
      exact ih (D-1) (Q-s.active.card) d fit.2.2 h _
  | decap j ct t ih =>
    have pos := fit.1
    by_cases refuse : ct ∈ h.entries j
    · simp only [compile,ite_eq_left refuse]
      exact ref_mono (ih none D Q (d-1) (fit.2 _) h i) (by omega) (by omega)
    · simp only [compile,ite_eq_right refuse]
      by_cases stop : i < 2
      · simp only [dite_eq_left stop]
        apply (DecapBridge.stop_fits _ _ _ _ _ _ _).mpr
        exact ⟨by omega,pos⟩
      · simp only [dite_eq_right stop]
        refine ⟨by omega,pos,fun k => ?_⟩
        have hh : Q+d-1 = Q+(d-1) := by omega
        rw [hh]
        exact ih (some k) D Q (d-1) (fit.2 _) h _

/-- No secret matrix or ambient table appears in these inputs; each initial
ket uses a single uniform shared oracle and zero occupied compressed cells. -/
def reference {I : Type} (A : I → Published p u cap) (mark : I → Finset (Addr p))
    (i : I → ℕ) (no yes : Field p) (P : I → Program p W n u) (h : I → History p u cap)
    (ψ : I → State L) (unit : ∀ x, ‖ψ x‖ = 1) (D Q d : ℕ) (fit : ∀ x, Parallel.Fits (P x) D Q d) :
    Figure5SharedExpansion.Reference p L I (Q+d) d where
  tree x := compile (A x) (mark x) no yes (P x) (h x) (i x)
  input x := uniformTable (ψ x)
  unit x := (uniform_norm (ψ x)).trans (unit x)
  init x := Sparse.uniform (ψ x)
  fits x := compile_fits (A x) (mark x) no yes (P x) D Q d (fit x) (h x) (i x)

end
end Frodo.Security.Figure5MeasuredMulti.Parallel.StoppedClock

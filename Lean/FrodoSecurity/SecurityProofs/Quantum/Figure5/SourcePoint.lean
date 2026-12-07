import SecurityProofs.Quantum.Figure5.ScoreClockIdentity
import SecurityProofs.Quantum.Figure5.FullClockCompiler
import SecurityProofs.Quantum.Figure5.MeasuredDigestCollision
import SecurityProofs.Quantum.Figure5.ClockSaltBlind
import SecurityProofs.Quantum.O2H

/-! Carry the whole framed source to the actual mark-blind score. The
seeded-design transfer of that score is stated separately. -/
namespace Frodo.Security.Figure5MeasuredMulti.Parallel.ScoreCarry
open Frodo Games Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumDecapInstrument
open QuantumParallel.Shared QROM QuantumDecapInstrument.Sequence QuantumDecapInstrument.Aligned
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5Profile.finitePub Figure5QuantumCPA.bodyFinite Figure5QuantumCPA.inputFinite
attribute [local instance 2100] scoreDeriveEq
attribute [local instance 2000] monitorDBFinite
set_option maxRecDepth 8000
set_option synthInstance.maxSize 3400
set_option maxHeartbeats 500000
set_option linter.unusedSectionVars false
variable {p : Profile} {W : Type} [Fintype W] [LinearOrder (Derive p)] {n u cap : ℕ}
local notation "B" => Basis p W n
local notation "V" => IssuanceState p (Parallel.Work p W n)
local notation "L" => Wire p W n
open Figure5MeasuredCCA (liftGate liftPort)
open Figure5MixtureSecurity Figure5Expansion
open private Figure5MeasuredMulti.scoreInit Figure5MeasuredMulti.scoreInit_bounds
  from SecurityProofs.Quantum.Figure5.MeasuredMultiProgrammed
open private Figure5QuantumCPA.mean_bind Figure5QuantumCPA.mean_pure from SecurityProofs.Quantum.Figure5.QuantumRecovery

def programmedSetup (pr : Ietf.Primitives) (cfg : Config p u cap) (core : CoreTape p u cap)
    (f : F p) (z : KeyTape p u cap) : MonitorSetup p u cap where
  pr := pr
  cfg := {cfg with f}
  core := core
  c := coreCipher pr cfg.keys core
  out := z
  worlds b := fProgram pr cfg core f z b
  off b a mark := fProgram_off pr cfg core f z b a (fun i eq => by
    have h₁ : (coreCipher pr cfg.keys core i).1 = a.1 := congrArg Prod.fst eq
    have h₂ : (coreCipher pr cfg.keys core i).2 = a.2.1 := congrArg (fun d : Final p => d.2.1) eq
    have h₃ : (core i).2.2 = a.2.2 := congrArg (fun d : Final p => d.2.2) eq
    exact (mark i).elim (fun x => x h₁) (fun x => x.elim (fun y => y h₂) (fun y => y h₃)))

private def startState (cfg : Config p u cap) (A : Parallel.Strategy p W n u) : V :=
  changeIso (X:=Derive p) (Y:=Pair p) (Z:=L)
    (uniformTable (X:=Derive p) (Y:=Pair p) (Z:=L) (stateFor cfg (compileStrategy A)))

private theorem startState_unit (cfg : Config p u cap) (A : Parallel.Strategy p W n u) : ‖startState cfg A‖=1 := by
  unfold startState
  exact ((changeIso (X:=Derive p) (Y:=Pair p) (Z:=L)).norm_map _).trans
    ((uniform_norm (X:=Derive p) (Y:=Pair p) (Z:=L) _).trans (stateFor_norm cfg (compileStrategy A)))

private theorem start_carry (C : MonitorSetup p u cap) (A : Parallel.Strategy p W n u) :
    carry (W:=W) (n:=n) C [] (startState C.cfg A) = uniformTable (X:=Derive p) (Y:=Pair p) (Z:=L) (stateFor C.cfg (compileStrategy A)) := by
  simp only [carry,startState,MonitorSetup.frames,List.map_nil,frameIso_apply,MultiFrame.frames_nil,
    changeIso_apply,Figure5MeasuredCompiler.change_twice_ket]


/-- The one normalized, unframed clock used to compare both whole worlds. -/
def referenceClock (A : Parallel.Strategy p W n u) (C : MonitorSetup p u cap)
    (D Q d : ℕ) (ok : ∀ pk, Parallel.Fits (A.play pk) D Q d) :
    Figure5ClockBlind.Clock B (Addr p) (2*Q+2*d) where
  tree := FullClock.clockTree (StoppedClock.publicOps (W:=W)) C.clockInput (A.play C.cfg.pubs) Hist.empty
  input := startState C.cfg A
  unit := startState_unit C.cfg A
  fit := FullClock.clock_fits (StoppedClock.publicOps (W:=W)) C.clockInput _ D Q d (ok _) _

def referenceSuccess (A : Parallel.Strategy p W n u) (C : MonitorSetup p u cap)
    (D Q d : ℕ) (ok : ∀ pk, Parallel.Fits (A.play pk) D Q d) : ℝ :=
  (referenceClock A C D Q d ok).success C.analysis.marks

set_option maxHeartbeats 0 in
theorem point_programmed_clock_of_batch (A : Parallel.Strategy p W n u) (pr : Ietf.Primitives)
    (cfg : Config p u cap) (core : CoreTape p u cap) (f : F p) (z : KeyTape p u cap)
    (D Q d : ℕ) (ok : ∀ pk, Parallel.Fits (A.play pk) D Q d) (pos : 0<2*Q+2*d)
    (B₀ : Batch (W:=W) (n:=n) (programmedSetup pr cfg core f z))
    (Bt : FullClock.BatchWitness (StoppedClock.publicOps (p:=p) (W:=W) (n:=n)) (programmedSetup pr cfg core f z).analysis)
    (same : ∀ s xs, B₀.op s xs = Bt.node s xs)
    (kind : ∀ s xs, (Bt.node s xs).kind = .publicQuery) :
    |Figure5MeasuredMulti.scoreInit (compileStrategy A) true pr cfg core (fProgram pr cfg core f z true) z -
      Figure5MeasuredMulti.scoreInit (compileStrategy A) true pr cfg core (fProgram pr cfg core f z false) z| ≤
    4 * Real.sqrt (((D:ℝ)+d)*((2*Q+2*d:ℕ):ℝ)*referenceSuccess A (programmedSetup pr cfg core f z) D Q d ok) +
      Figure5ProspectiveCollision.bad (fun i => cfg.g (cfg.keys i).1) := by
  let C := programmedSetup pr cfg core f z
  let ops := StoppedClock.publicOps (p:=p) (W:=W) (n:=n)
  let t := FullClock.monitorTree ops C.analysis Bt (A.play cfg.pubs) Hist.empty []
  let v := startState C.cfg A
  by_cases good : Function.Injective (fun i => cfg.g (cfg.keys i).1)
  · rw [Figure5ProspectiveCollision.bad,ite_eq_left good,add_zero]
    have eq (b : Bool) : Transport.score b t v =
        Figure5MeasuredMulti.scoreInit (compileStrategy A) true pr cfg core (fProgram pr cfg core f z b) z := by
      have e := monitor_score C B₀ rfl good (A.play cfg.pubs) Hist.empty [] (historyContains_empty C.c)
        (by simp [Recorded]) b v
      rw [monitor_eq_clock C B₀ ops Bt same,start_carry] at e
      exact e
    rw [←eq true,←eq false]
    exact FullClock.score_gap_by_clock ops C.analysis Bt kind (A.play cfg.pubs) D Q d
      (ok cfg.pubs) Hist.empty [] v (startState_unit C.cfg A) pos
  · rw [Figure5ProspectiveCollision.bad,ite_eq_right good]
    let v₁ := Figure5MeasuredMulti.scoreInit (compileStrategy A) true pr cfg core (fProgram pr cfg core f z true) z
    let v₀ := Figure5MeasuredMulti.scoreInit (compileStrategy A) true pr cfg core (fProgram pr cfg core f z false) z
    change |v₁-v₀| ≤ _
    have h₁ : 0 ≤ v₁ ∧ v₁ ≤ 1 := Figure5MeasuredMulti.scoreInit_bounds ..
    have h₀ : 0 ≤ v₀ ∧ v₀ ≤ 1 := Figure5MeasuredMulti.scoreInit_bounds ..
    exact (abs_le.mpr ⟨by linarith [h₁.1,h₀.2],by linarith [h₁.2,h₀.1]⟩).trans
      (le_add_of_nonneg_left (mul_nonneg (by norm_num) (Real.sqrt_nonneg _)))



end
end Frodo.Security.Figure5MeasuredMulti.Parallel.ScoreCarry

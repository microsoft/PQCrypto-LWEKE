import SecurityProofs.Quantum.AlignedDatabase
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
set_option maxHeartbeats 650000
variable {p : Profile} {W : Type} [Fintype W] [LinearOrder (Derive p)] {n : ℕ}
local instance (priority := 2100) batchDecDerive (p : Profile) [o : LinearOrder (Derive p)] : DecidableEq (Derive p) := o.toDecidableEq

abbrev Wire (p : Profile) (W : Type) (n : ℕ) := Figure5MeasuredCCA.Work p (Parallel.Work p W n)
abbrev Basis (p : Profile) (W : Type) (n : ℕ) := Wire p W n × DB (Derive p) (Pair p)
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

/-- The two typed lookups used to define the mark. The typed ports have a
fixed dummy address on other tags; charging that address can only enlarge
the mark. Every active lane supplies at most two candidate addresses. -/
def derivWire (i : Fin n) (w : L) : Derive p := (QuantumMeasuredParallel.g2 (p:=p) (W:=W) i).address w.2

def finalWire (i : Fin n) (w : L) : Final p := (QuantumMeasuredParallel.finalHash (p:=p) (W:=W) i).address w.2

def Miss (js : List (Fin n)) (deriv : Finset (Derive p)) (final : Finset (Final p)) (w : L) : Prop :=
  ∀ j ∈ js, derivWire j w ∉ deriv ∧ finalWire j w ∉ final

def batchMark (js : List (Fin n)) (deriv : Finset (Derive p)) (final : Finset (Final p)) : Finset B :=
  visibleMark (X:=Derive p) (Y:=Pair p) (fun w : L => ¬Miss js deriv final w)

private theorem miss_eq (js : List (Fin n)) (S : Finset (Derive p)) (T : Finset (Final p))
    (z w : L) (eq : z.2.1=w.2.1) : Miss js S T z ↔ Miss js S T w := by
  have g (j : Fin n) : derivWire j z=derivWire j w := by simp only [derivWire,QuantumMeasuredParallel.g2,QuantumMeasuredParallel.port,eq]
  have f (j : Fin n) : finalWire j z=finalWire j w := by simp only [finalWire,QuantumMeasuredParallel.finalHash,QuantumMeasuredParallel.port,eq]
  simp only [Miss,g,f]

private def workQuery {X Y : Type} (P : Port X Y (Parallel.Work p W n)) (f : X→Y) : Unitary B :=
  liftWork (X:=Derive p) (Y:=Pair p) (liftGate (fixedQuery P f))

private theorem workQuery_at {X Y : Type} (P : Port X Y (Parallel.Work p W n))
    (f : X→Y) (v : V) (w : L) (db : DB (Derive p) (Pair p)) :
    workQuery P f v (w,db) = v ((w.1,(P.write (f (P.address w.2))).symm w.2),db) := by
  rcases w with ⟨tag,w⟩
  rw [workQuery,liftWork_eq]
  change liftGate (fixedQuery P f) (Sequence.atTable v db) (tag,w) = _
  rw [liftGate,QuantumChallengeCell.act_apply]
  rfl

private theorem preserve_inverse {X Y : Type} (P : Port X Y (Parallel.Work p W n))
    (writes : ∀ y w, (P.write y w).1=w.1) (y : Y) (w : Parallel.Work p W n) :
    ((P.write y).symm w).1=w.1 := by
  simpa only [Equiv.apply_symm_apply] using (writes y ((P.write y).symm w)).symm

private theorem work_keeps {X Y : Type} (P : Port X Y (Parallel.Work p W n))
    (writes : ∀ y w, (P.write y w).1=w.1) (f : X→Y)
    (all : List (Fin n)) (S : Finset (Derive p)) (T : Finset (Final p)) (v : V)
    (support : Supports (Miss all S T) v) : Supports (Miss all S T) (workQuery P f v) := by
  intro w db bad
  rw [workQuery_at]
  exact support _ _ (fun good => bad ((miss_eq all S T _ _ (preserve_inverse P writes _ _)).mp good))

private theorem g2_keeps (j : Fin n) (all : List (Fin n)) (S : Finset (Derive p)) (T : Finset (Final p))
    (v : V) (support : Supports (Miss all S T) v) :
    Supports (Miss all S T) (readIso (liftPort (p:=p) (QuantumMeasuredParallel.g2 (p:=p) (W:=W) j)) v) := by
  refine read_preserves (X:=Derive p) (Y:=Pair p) (Z:=L)
    (liftPort (p:=p) (QuantumMeasuredParallel.g2 (p:=p) (W:=W) j)) (Miss all S T) ?_ v support
  intro val w
  apply miss_eq
  cases val with
  | none => rfl
  | some y =>
    change (((QuantumMeasuredParallel.g2 (p:=p) (W:=W) j).write y).symm w.2).1 = w.2.1
    exact preserve_inverse _ (fun _ _ => rfl) y w.2

/-- Pointwise agreement for the final typed port on the supported miss
slice. Unmatched address tags are not measured in either world. -/
private theorem final_off (j : Fin n) (all : List (Fin n)) (hj : j ∈ all)
    (S : Finset (Derive p)) (T : Finset (Final p)) (f h : F p)
    (off : ∀ a ∉ T, h a=f a) (v : V) (support : Supports (Miss all S T) v) :
    workQuery (QuantumMeasuredParallel.finalHash (p:=p) (W:=W) j) h v =
      workQuery (QuantumMeasuredParallel.finalHash (p:=p) (W:=W) j) f v := by
  ext ⟨w,db⟩
  rw [workQuery_at,workQuery_at]
  let P := QuantumMeasuredParallel.finalHash (p:=p) (W:=W) j
  by_cases e : Miss all S T w
  · exact congrArg (fun y => v ((w.1,(P.write y).symm w.2),db)) (off (finalWire j w) (e j hj).2)
  · have nope (y : Field p) : ¬ Miss all S T (w.1,(P.write y).symm w.2) :=
      fun yes => e ((miss_eq all S T _ _ (preserve_inverse P (fun _ _ => rfl) y w.2)).mp yes)
    exact (support _ _ (nope _)).trans (support _ _ (nope _)).symm

/-- Exact physical realization of one tagged lane, on the compressed ket. -/
def laneIso (j : Fin n) (g : G₁ p) (f : F p) : Unitary B :=
  ((workQuery (QuantumMeasuredParallel.g1 (p:=p) (W:=W) j) g).trans
    (readIso (liftPort (p:=p) (QuantumMeasuredParallel.g2 (p:=p) (W:=W) j)))).trans
    (workQuery (QuantumMeasuredParallel.finalHash (p:=p) (W:=W) j) f)

def batchIso (g : G₁ p) (f : F p) : List (Fin n) → Unitary B
  | [] => LinearIsometryEquiv.refl ℂ _
  | j :: js => (laneIso j g f).trans (batchIso g f js)

local notation "BI" => batchIso (p:=p) (W:=W) (n:=n)
local notation "LI" => laneIso (p:=p) (W:=W) (n:=n)

theorem lane_keeps (j : Fin n) (all : List (Fin n)) (S : Finset (Derive p)) (T : Finset (Final p))
    (g : G₁ p) (f : F p) (v : V) (support : Supports (Miss all S T) v) :
    Supports (Miss all S T) (LI j g f v) := by
  let G := QuantumMeasuredParallel.g1 (p:=p) (W:=W) j
  let Fp := QuantumMeasuredParallel.finalHash (p:=p) (W:=W) j
  let u : V := workQuery G g v
  let w : V := readIso (liftPort (p:=p) (QuantumMeasuredParallel.g2 (p:=p) (W:=W) j)) u
  have hu := work_keeps (p:=p) G (fun _ _ => rfl) g all S T v support
  have hw := g2_keeps (p:=p) (W:=W) j all S T u hu
  exact work_keeps (p:=p) Fp (fun _ _ => rfl) f all S T w hw


end
end Frodo.Security.Figure5MeasuredMulti.Parallel

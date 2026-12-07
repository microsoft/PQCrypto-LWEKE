import SecurityProofs.Quantum.SimFactor
import SecurityProofs.Quantum.JointMeasuredTransportFactor

/-! The all-state simulator factorization as an actual `Transport.Local`.
The local world maps run the measured simulator at a framed input; only the
analysis-side miss map applies the mark between extraction and the reply. -/
namespace Frodo.Security.QuantumDecapInstrument.SimFactor
open Frodo Figure5Profile QuantumPuncture QuantumExtract Sequence
open QuantumParallel.Shared.Transport (Instrument Reference Local Tree)
open MultiFrame (frames)
open CrossUserFrame (compressedBranch)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxRecDepth 6500
set_option maxHeartbeats 230000

local instance (priority := 2000) localDBFinite (D A : Type) [Fintype D] [Fintype A] :
    Fintype (D → Option A) :=
  @Pi.instFintype D (fun _ => Option A) (Classical.typeDecidableEq D) inferInstance (fun _ => inferInstance)

variable {X Z : Type} [LinearOrder X] [Fintype X] [Fintype Z] {p : Profile}
local notation "Y" => G2Answer p
local notation "V" => Ket X Y Z
local notation "B" => Z × DB X Y

/-- The born-complete, common opening instrument. -/
def extractionInstrument (pr : Ietf.Primitives) (r : Request p X) : Instrument B (Option X) where
  branch v t := privateProjection pr r v t
  sub u v t := privateProjection_sub pr r t u v
  bound v := (privateProjection_total pr r v).le

theorem extractionInstrument_total (pr : Ietf.Primitives) (r : Request p X) :
    (extractionInstrument (Z:=Z) pr r).Total := privateProjection_total pr r

/-- The visible reply, conditional on a private result shared by the worlds. -/
def postInstrument (xs : List (X × Y)) (pr : Ietf.Primitives) (r : Request p X)
    (F : List Bool → Field p) (t : Option X) : Instrument B (Field p) where
  branch o k := postHash xs pr r F t k o
  sub u v k := postHash_sub xs pr r F t k u v
  bound o := (postHash_total xs pr r F t o).le

theorem postInstrument_total (xs : List (X × Y)) (pr : Ietf.Primitives) (r : Request p X)
    (F : List Bool → Field p) (t : Option X) :
    (postInstrument (Z:=Z) xs pr r F t).Total := postHash_total xs pr r F t

/-- Reference opening and reply are unframed. `cover` contains the union of
installed frames in the two aligned worlds, but may be larger. -/
def reference (cover : List (X × Y)) (pr : Ietf.Primitives) (r : Request p X)
    (R : List Bool → Field p) (programmed : Finset (List Bool)) : Reference B (Option X) (Field p) where
  extract := extractionInstrument pr r
  marked := postMark cover pr r programmed
  finish := postInstrument [] pr r R

theorem reference_total (cover : List (X × Y)) (pr : Ietf.Primitives) (r : Request p X)
    (R : List Bool → Field p) (programmed : Finset (List Bool)) :
    (reference (Z:=Z) cover pr r R programmed).Total :=
  ⟨extractionInstrument_total pr r,postInstrument_total [] pr r R⟩

/-- A charged decapsulation node, constructed from all-state agreement of
its post-instruments on the kept coordinates. The usual public continuation
uses only `e.2`, the visible key. -/
def decapLocal (fs : Bool → List (X × Y)) (cover : List (X × Y))
    (covered : ∀ b e, e ∈ fs b → e ∈ cover) (pr : Ietf.Primitives) (r : Request p X)
    (F : Bool → List Bool → Field p) (R : List Bool → Field p) (programmed : Finset (List Bool))
    (agree : ∀ b addr, addr ∉ programmed → F b addr = R addr) : Local B := by
  let ref : Reference B (Option X) (Field p) := reference cover pr r R programmed
  let posts : Bool → Option X → Instrument B (Field p) := fun b => postInstrument (fs b) pr r (F b)
  have same (b : Bool) (t : Option X) (o : V) (k : Field p) :
      (posts b t).branch (keep (ref.marked t) o) k = (ref.finish t).branch (keep (ref.marked t) o) k := by
    apply postHash_agree_keep_cover (fs b) [] cover _ pr r (F b) R programmed (agree b) t k o
    intro e he
    exact covered b e (by simpa using he)
  have ok := ref.compatible_of_agree posts same
  exact ref.toDecap (fun b => ref.extract.comp (posts b))
    (fun b => Instrument.comp_total _ _ (extractionInstrument_total pr r) (postInstrument_total (fs b) pr r (F b))) ok

/-- The local world map is exactly the actual `.sim` branch, not merely a
locally compatible substitute. Only this identification needs safe frames. -/
theorem decapLocal_world (fs : Bool → List (X × Y)) (cover : List (X × Y))
    (covered : ∀ b e, e ∈ fs b → e ∈ cover) (pr : Ietf.Primitives) (r : Request p X)
    (F : Bool → List Bool → Field p) (R : List Bool → Field p) (programmed : Finset (List Bool))
    (agree : ∀ b addr, addr ∉ programmed → F b addr = R addr)
    (b : Bool) (safe : ∀ e ∈ fs b, e.2 ∉ targetFiber pr r e.1)
    (v : V) (t : Option X) (k : Field p) :
    (decapLocal fs cover covered pr r F R programmed agree).world b v (t,k) =
      (frames (fs b)).symm (compressedBranch pr r (F b) (frames (fs b) v) t k) := by
  exact postHash_factor (fs b) pr r (F b) safe v t k

/-- No norm is lost by the common opening and reply other than the explicit
mark. The charge is one decapsulation, with no public-layer charge. -/
theorem decapLocal_conserves (fs : Bool → List (X × Y)) (cover : List (X × Y))
    (covered : ∀ b e, e ∈ fs b → e ∈ cover) (pr : Ietf.Primitives) (r : Request p X)
    (F : Bool → List Bool → Field p) (R : List Bool → Field p) (programmed : Finset (List Bool))
    (agree : ∀ b addr, addr ∉ programmed → F b addr = R addr) (v : V) :
    let a := decapLocal (Z:=Z) fs cover covered pr r F R programmed agree
    a.kind = .decapQuery ∧ a.mass v + (∑ e, ‖a.miss v e‖^2) = ‖v‖^2 := by
  intro a
  exact ⟨rfl, (reference (Z:=Z) cover pr r R programmed).miss_conserves (reference_total cover pr r R programmed) v⟩

/-- The typed continuation can inspect the key, but not the private index. -/
def decapNode (fs : Bool → List (X × Y)) (cover : List (X × Y))
    (covered : ∀ b e, e ∈ fs b → e ∈ cover) (pr : Ietf.Primitives) (r : Request p X)
    (F : Bool → List Bool → Field p) (R : List Bool → Field p) (programmed : Finset (List Bool))
    (agree : ∀ b addr, addr ∉ programmed → F b addr = R addr) (next : Field p → QuantumParallel.Shared.Transport.Tree B) : QuantumParallel.Shared.Transport.Tree B :=
  .node (decapLocal fs cover covered pr r F R programmed agree) (fun e => next e.2)

/-- Exact ordinary public score through a measured decapsulation, with every
private outcome summed out. The instrument is not replaced by a query budget. -/
theorem decapNode_score (fs : Bool → List (X × Y)) (cover : List (X × Y))
    (covered : ∀ b e, e ∈ fs b → e ∈ cover) (pr : Ietf.Primitives) (r : Request p X)
    (F : Bool → List Bool → Field p) (R : List Bool → Field p) (programmed : Finset (List Bool))
    (agree : ∀ b addr, addr ∉ programmed → F b addr = R addr) (next : Field p → QuantumParallel.Shared.Transport.Tree B)
    (b : Bool) (safe : ∀ e ∈ fs b, e.2 ∉ targetFiber pr r e.1) (v : V) :
    QuantumParallel.Shared.Transport.score b (decapNode fs cover covered pr r F R programmed agree next) v =
      ∑ t : Option X, ∑ k : Field p, QuantumParallel.Shared.Transport.score b (next k)
        ((frames (fs b)).symm (compressedBranch pr r (F b) (frames (fs b) v) t k)) := by
  rw [decapNode,QuantumParallel.Shared.Transport.score]
  change (∑ e : Option X × Field p, QuantumParallel.Shared.Transport.score b (next e.2)
    ((decapLocal fs cover covered pr r F R programmed agree).world b v e)) = _
  rw [Fintype.sum_prod_type]
  simp only [decapLocal_world fs cover covered pr r F R programmed agree b safe]

end
end Frodo.Security.QuantumDecapInstrument.SimFactor

import SecurityProofs.Quantum.SimFactorLocal
import SecurityProofs.Quantum.JointAddressClockTransport

/-! Exact ordinary recovery labels for the checked Figure 5 measured
simulator. The clock stage depends on the request and the ordinary final
function, never on installed frames or the hidden marked-address set. -/
namespace Frodo.Security.QuantumDecapInstrument.SimFactor.AddressRecovery
open Frodo Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumExtract Sequence QROM
open QuantumParallel.Shared.AddressClock (Stage accepts unionMark measuredStage Covers cover_mass)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5Profile.finitePub Figure5QuantumCPA.bodyFinite
set_option linter.unusedSectionVars false
set_option maxRecDepth 7000
set_option maxHeartbeats 350000

local instance (priority := 2000) localDBFinite (D A : Type) [Fintype D] [Fintype A] :
    Fintype (D → Option A) :=
  @Pi.instFintype D (fun _ => Option A) (Classical.typeDecidableEq D) inferInstance (fun _ => inferInstance)

variable {p : Profile} {Z : Type} [Fintype Z] [LinearOrder (Derive p)]
local notation "X" => Derive p
local notation "Y" => Pair p
local notation "B" => Z × DB X Y
local notation "V" => Ket X Y Z

/-- The final key suffix selected by the ordinary simulated reply, including
fallback when extraction or verification fails. No hash value is needed. -/
def simSuffix (pr : Ietf.Primitives) (r : Request p X) (t : Option X) (db : DB X Y) : Field p :=
  match t with
  | none => r.fallback
  | some x => match db x with
    | none => r.fallback
    | some y => if y ∈ targetFiber pr r x then y.2 else r.fallback

def simFinal (pr : Ietf.Primitives) (r : Request p X) (t : Option X) (db : DB X Y) : Final p :=
  (r.ct.1,r.ct.2,simSuffix pr r t db)

theorem simFinal_serialized (pr : Ietf.Primitives) (r : Request p X) (t : Option X) (db : DB X Y) :
    serialized p (.inr (.inr (simFinal pr r t db))) = Measured.simInput pr r t db := by
  cases t with
  | none => rfl
  | some x =>
    cases h : db x with
    | none => simp only [simFinal,simSuffix,Measured.simInput,h]; rfl
    | some y =>
      by_cases q : y ∈ targetFiber pr r x <;>
        simp only [simFinal,simSuffix,Measured.simInput,h,q,ite_true,ite_false] <;> rfl

/-- The extraction index is absent on the `none` branch. Both labels are
only read when the clock selects them, never in ordinary decapsulation. -/
def label0 (t : Option X) (_ : B) : Option (Addr p) := t.map (fun x => .inr (.inl x))

def label1 (pr : Ietf.Primitives) (r : Request p X) (t : Option X) (i : B) : Option (Addr p) :=
  some (.inr (.inr (simFinal pr r t i.2)))

def labels (pr : Ietf.Primitives) (r : Request p X) (t : Option X) (j : Fin 2) (i : B) : Option (Addr p) :=
  if j.val = 0 then label0 t i else label1 pr r t i

@[simp] theorem labels_zero (pr : Ietf.Primitives) (r : Request p X) (t : Option X) (i : B) :
    labels pr r t 0 i = label0 t i := rfl

@[simp] theorem labels_one (pr : Ietf.Primitives) (r : Request p X) (t : Option X) (i : B) :
    labels pr r t 1 i = label1 pr r t i := rfl

/-- The installed addresses matter only in this proof. A whole installed
branch is paid by its G₂ label. Any other marked basis is paid by the
serialized final input, using injectivity of the full tagged serialization. -/
theorem postMark_subset (xs : List (X × Y)) (pr : Ietf.Primitives) (r : Request p X)
    (raw : Finset (List Bool)) (marks : Finset (Addr p))
    (installed : ∀ e ∈ xs, Sum.inr (Sum.inl e.1) ∈ marks)
    (rawCovered : raw ⊆ marks.image (serialized p)) (t : Option X) :
    postMark (Z:=Z) xs pr r raw t ⊆ unionMark marks (labels pr r t) := by
  intro i hi
  refine Finset.mem_filter.mpr ⟨Finset.mem_univ _,?_⟩
  by_cases h : installedHit xs t
  · obtain ⟨e,mem,ht⟩ := h
    refine ⟨0,?_⟩
    simpa only [labels_zero,label0,ht,Option.map_some,accepts] using installed e mem
  · have hm := (Finset.mem_filter.mp (show i ∈ Finset.univ.filter (fun u : B => Measured.simInput pr r t u.2 ∈ raw)
      by simpa only [postMark,ite_eq_right h] using hi)).2
    obtain ⟨b, marked, same⟩ := Finset.mem_image.mp (rawCovered hm)
    have eq : b = Sum.inr (Sum.inr (simFinal pr r t i.2)) :=
      serialized_injective p (same.trans (simFinal_serialized pr r t i.2).symm)
    refine ⟨1,?_⟩
    simpa only [labels_one,label1,accepts,←eq] using marked

theorem postMark_subset_image (xs : List (X × Y)) (pr : Ietf.Primitives) (r : Request p X)
    (marks : Finset (Addr p)) (installed : ∀ e ∈ xs, Sum.inr (Sum.inl e.1) ∈ marks) (t : Option X) :
    postMark (Z:=Z) xs pr r (marks.image (serialized p)) t ⊆ unionMark marks (labels pr r t) :=
  postMark_subset xs pr r _ marks installed (fun _ h => h) t

/-- The genuine simulator opening and visible, unframed post-hash instrument.
The stage and both labels are independent of the monitor's installed list
and all mark sets. -/
def simStage (pr : Ietf.Primitives) (r : Request p X) (R : List Bool → Field p) : Stage B (Addr p) :=
  measuredStage {
    Outcome := Option X
    finite := inferInstance
    branch := (extractionInstrument (Z:=Z) pr r).branch
    sub := (extractionInstrument (Z:=Z) pr r).sub
    total := extractionInstrument_total pr r }
    (fun t => (postInstrument (Z:=Z) [] pr r R t).branch)
    (postInstrument_total [] pr r R) (labels pr r)

@[simp] theorem simStage_slots (pr : Ietf.Primitives) (r : Request p X) (R : List Bool → Field p)
    (t : Option X) : (simStage (Z:=Z) pr r R).slots t = 2 := rfl

/-- Total mass even when a selected address label is absent. This is a
property of the ordinary (non-stopped) simulator for each incoming state. -/
theorem simStage_total (pr : Ietf.Primitives) (r : Request p X) (R : List Bool → Field p) (v : V) :
    let a := simStage (Z:=Z) pr r R
    (∑ t : a.prep.Outcome, ∑ k : a.Out, ‖a.ordinary t (a.prep.branch v t) k‖^2) = ‖v‖^2 := by
  intro a
  simp_rw [a.ordinary_total,a.prep.total]

theorem simStage_reference (xs : List (X × Y)) (pr : Ietf.Primitives) (r : Request p X)
    (R : List Bool → Field p) (raw : Finset (List Bool)) (v : V) (t : Option X) (k : Field p) :
    let a := simStage (Z:=Z) pr r R
    (reference xs pr r R raw).ordinary.branch v (t,k) = a.ordinary t (a.prep.branch v t) k := rfl

theorem simStage_local (fs : Bool → List (X × Y)) (xs : List (X × Y))
    (covered : ∀ b e, e ∈ fs b → e ∈ xs) (pr : Ietf.Primitives) (r : Request p X)
    (F : Bool → List Bool → Field p) (R : List Bool → Field p) (raw : Finset (List Bool))
    (agree : ∀ b addr, addr ∉ raw → F b addr = R addr) (v : V) (t : Option X) (k : Field p) :
    let a := simStage (Z:=Z) pr r R
    (decapLocal fs xs covered pr r F R raw agree).ordinary v (t,k) = a.ordinary t (a.prep.branch v t) k := rfl

/-- Only the local node is wired here. Each public key reply's continuation
may be covered separately; no concrete adversary tree is assumed. -/
theorem decap_covers (fs : Bool → List (X × Y)) (xs : List (X × Y))
    (covered : ∀ b e, e ∈ fs b → e ∈ xs) (pr : Ietf.Primitives) (r : Request p X)
    (F : Bool → List Bool → Field p) (R : List Bool → Field p) (raw : Finset (List Bool))
    (agree : ∀ b addr, addr ∉ raw → F b addr = R addr) (marks : Finset (Addr p))
    (installed : ∀ e ∈ xs, Sum.inr (Sum.inl e.1) ∈ marks) (rawCovered : raw ⊆ marks.image (serialized p))
    (kr : Field p → QuantumParallel.Shared.Transport.Tree B)
    (ka : Field p → QuantumParallel.Shared.AddressClock.Tree B (Addr p))
    (next : ∀ k, Covers marks (kr k) (ka k)) :
    Covers marks (decapNode fs xs covered pr r F R raw agree kr) (.node (simStage pr r R) ka) := by
  change Covers marks (.node (decapLocal fs xs covered pr r F R raw agree) (fun e => kr e.2))
    (.node (simStage pr r R) ka)
  refine Covers.node (Equiv.refl (Option X × Field p)) (fun v t k => ?_) (fun v => ?_) (fun _ k => next k)
  · exact simStage_local fs xs covered pr r F R raw agree v t k
  · exact cover_mass marks (simStage pr r R) (postMark (Z:=Z) xs pr r raw)
      (postMark_subset xs pr r raw marks installed rawCovered) v

end
end Frodo.Security.QuantumDecapInstrument.SimFactor.AddressRecovery

import SecurityProofs.Quantum.JointAddressClock
import SecurityProofs.Quantum.Figure5.QuantumXOF

/-! A public Figure 5 batch prints two typed address candidates per active
lane, both evaluated on the original prepared state. No mark set or world
frame is an argument to the stage or its label functions. -/
namespace Frodo.Security.Figure5BatchAddressClock
open Frodo QROM QuantumPuncture Figure5QuantumCPA Figure5Profile
open QuantumParallel.Shared.AddressClock (Stage accepts unionMark publicStage)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5Profile.finitePub Figure5QuantumCPA.bodyFinite
set_option linter.unusedSectionVars false
set_option maxRecDepth 6500
set_option maxHeartbeats 320000

variable {p : Profile} {I J : Type} [Fintype I]

def tagDeriv (x : Derive p) : Addr p := .inr (.inl x)
def tagFinal (x : Final p) : Addr p := .inr (.inr x)

def typedMarks (S : Finset (Derive p)) (T : Finset (Final p)) : Finset (Addr p) :=
  S.image tagDeriv ∪ T.image tagFinal

@[simp] theorem mem_tagDeriv (S : Finset (Derive p)) (T : Finset (Final p)) (x : Derive p) :
    tagDeriv x ∈ typedMarks S T ↔ x ∈ S := by
  simp [typedMarks,tagDeriv,tagFinal,Finset.mem_image]

@[simp] theorem mem_tagFinal (S : Finset (Derive p)) (T : Finset (Final p)) (x : Final p) :
    tagFinal x ∈ typedMarks S T ↔ x ∈ T := by
  simp [typedMarks,tagDeriv,tagFinal,Finset.mem_image]

/-- `g` and `f` are the typed port addresses (e.g. `derivWire` and
`finalWire` lifted to the full basis), not the values of either oracle. -/
def labels (js : List J) (g : J → I → Derive p) (f : J → I → Final p) : List (I → Addr p) :=
  js.flatMap fun j => [fun i => tagDeriv (g j i),fun i => tagFinal (f j i)]

theorem labels_length (js : List J) (g : J → I → Derive p) (f : J → I → Final p) :
    (labels js g f).length = 2*js.length := by
  induction js with
  | nil => rfl
  | cons j js ih => simp only [labels,List.flatMap_cons,List.length_append,List.length_cons,List.length_nil] at ih ⊢; omega

def batchStage (prepare ordinary : Unitary I) (js : List J)
    (g : J → I → Derive p) (f : J → I → Final p) : Stage I (Addr p) :=
  publicStage prepare ordinary (labels js g f)

theorem batchStage_slots (prepare ordinary : Unitary I) (js : List J)
    (g : J → I → Derive p) (f : J → I → Final p) :
    (batchStage prepare ordinary js g f).slots () = 2*js.length := labels_length js g f

theorem batchStage_ordinary (prepare ordinary : Unitary I) (js : List J)
    (g : J → I → Derive p) (f : J → I → Final p) (v : State I) :
    let a := batchStage prepare ordinary js g f
    a.ordinary () (a.prep.branch v ()) () = ordinary (prepare v) := rfl

/-- Exactly the union tested by the paired public ports. Candidate reads
are not interleaved with queries; both inspect the same coordinate. -/
theorem batchStage_union (prepare ordinary : Unitary I) (js : List J)
    (g : J → I → Derive p) (f : J → I → Final p) (S : Finset (Derive p)) (T : Finset (Final p)) :
    unionMark (typedMarks S T) ((batchStage prepare ordinary js g f).label ()) =
      Finset.univ.filter (fun i => ∃ j ∈ js, g j i ∈ S ∨ f j i ∈ T) := by
  ext i
  simp only [unionMark,Finset.mem_filter,Finset.mem_univ,true_and]
  constructor
  · rintro ⟨q,hq⟩
    change accepts (typedMarks S T) (some ((labels js g f).get q i)) at hq
    have mem := List.get_mem (labels js g f) q
    obtain ⟨j,hj,hm⟩ := List.mem_flatMap.mp mem
    simp only [List.mem_cons,List.not_mem_nil,or_false] at hm
    refine ⟨j,hj,?_⟩
    rcases hm with eq | eq
    · left; simpa only [eq,accepts,mem_tagDeriv] using hq
    · right; simpa only [eq,accepts,mem_tagFinal] using hq
  · rintro ⟨j,hj,hm⟩
    have labelEq (L : I → Addr p) (h : L ∈ [fun i => tagDeriv (g j i),fun i => tagFinal (f j i)])
        (ok : L i ∈ typedMarks S T) : ∃ q, accepts (typedMarks S T) ((batchStage prepare ordinary js g f).label () q i) := by
      obtain ⟨q,same⟩ := List.mem_iff_get.mp (List.mem_flatMap.mpr ⟨j,hj,h⟩ : L ∈ labels js g f)
      refine ⟨q,?_⟩
      change (labels js g f).get q i ∈ typedMarks S T
      unfold labels
      rw [same]
      exact ok
    rcases hm with hg | hf
    · exact labelEq (fun z => tagDeriv (g j z)) (by simp) ((mem_tagDeriv ..).mpr hg)
    · exact labelEq (fun z => tagFinal (f j z)) (by simp) ((mem_tagFinal ..).mpr hf)

section ActualPorts

open private QuantumMeasuredParallel.g2 QuantumMeasuredParallel.finalHash
  from SecurityProofs.Quantum.MeasuredParallel

variable {W : Type} [Fintype W] {n : ℕ}

abbrev LaneWire (p : Profile) (W : Type) (n : ℕ) :=
  Figure5MeasuredCCA.Work p (QuantumMeasuredParallel.Workspace p W n)

/-- Exactly the typed G₂ and F port addresses used in the measured parallel
controller, including the fixed dummy address at an unmatched tag. -/
def derivWire (j : Fin n) (w : LaneWire p W n) : Derive p :=
  (QuantumMeasuredParallel.g2 (W:=W) j).address w.2

def finalWire (j : Fin n) (w : LaneWire p W n) : Final p :=
  (QuantumMeasuredParallel.finalHash (W:=W) j).address w.2

/-- A public stage using the actual lane addresses on a projection to the
wire register. The projection is normally `Prod.fst` on the shared basis. -/
def wireStage (prepare ordinary : Unitary I) (js : List (Fin n)) (wireOf : I → LaneWire p W n) :
    Stage I (Addr p) :=
  batchStage prepare ordinary js (fun j i => derivWire j (wireOf i)) (fun j i => finalWire j (wireOf i))

theorem wireStage_union (prepare ordinary : Unitary I) (js : List (Fin n))
    (wireOf : I → LaneWire p W n) (S : Finset (Derive p)) (T : Finset (Final p)) :
    unionMark (typedMarks S T) ((wireStage prepare ordinary js wireOf).label ()) =
      Finset.univ.filter (fun i => ¬∀ j ∈ js, derivWire j (wireOf i) ∉ S ∧ finalWire j (wireOf i) ∉ T) := by
  change unionMark (typedMarks S T) ((batchStage prepare ordinary js
    (fun j i => derivWire j (wireOf i)) (fun j i => finalWire j (wireOf i))).label ()) = _
  rw [batchStage_union]
  ext i
  simp only [Finset.mem_filter,Finset.mem_univ,true_and]
  constructor
  · rintro ⟨j,hj,h⟩ no
    exact h.elim (no j hj).1 (no j hj).2
  · intro no
    by_contra noCandidate
    apply no
    intro j hj
    exact ⟨fun h => noCandidate ⟨j,hj,Or.inl h⟩,fun h => noCandidate ⟨j,hj,Or.inr h⟩⟩

end ActualPorts

end
end Frodo.Security.Figure5BatchAddressClock

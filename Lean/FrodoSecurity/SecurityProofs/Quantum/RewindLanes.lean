import SecurityProofs.Quantum.RewindBatch
import SecurityProofs.Quantum.RewindPort

/-! A port-level criterion for grouping parallel queries. The first input
and final output unitaries are unrestricted. Within the batch, each
response permutation preserves all later tested addresses. -/
namespace Frodo.Security.QuantumPuncture.Rewind.Batch
open Rewind.Frame Public Serial Finset
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 250000
set_option maxRecDepth 3500
set_option synthInstance.maxSize 2000
set_option pp.maxSteps 300
variable {Z J PK M S R C K : Type} [Fintype Z] [Fintype J] [Fintype PK]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [Fintype R] [Nonempty R]
  [Fintype C] [Fintype K] [Nonempty K] [LinearOrder (Address PK M S)]

attribute [local instance 2000] Classical.typeDecidableEq

/-- The address tested for an H lane drops the ciphertext, just as in
the monitor. A disjoint output register suffices for this condition. -/
def Preserves : Call Z J PK M S R C K → Call Z J PK M S R C K → Prop
  | .g _ p _, later => ∀ y z, later.address (p.write y z) = later.address z
  | .h _ p _, later => ∀ y z, later.address (p.write y z) = later.address z

def Lanes (ops : List (Op Z J PK M S R C K)) : Prop :=
  ops.Pairwise fun earlier later =>
    earlier.after = LinearIsometryEquiv.refl ℂ _ ∧
    later.before = LinearIsometryEquiv.refl ℂ _ ∧
    Preserves earlier.call later.call

private def hit (x : J → Address PK M S) (ops : List (Op Z J PK M S R C K)) (z : Z) : Prop :=
  ∃ o ∈ ops, ∃ j, o.call.address z = x j

private def label (x : J → Address PK M S) (ops : List (Op Z J PK M S R C K)) (z : Z) :
    Option Unit := if hit x ops z then some () else none

private theorem label_eq (x : J → Address PK M S) (ops : List (Op Z J PK M S R C K))
    {z z' : Z} (agree : ∀ o ∈ ops, o.call.address z' = o.call.address z) :
    label x ops z' = label x ops z := by
  have h : hit x ops z' ↔ hit x ops z := by
    constructor
    · rintro ⟨o,ho,j,hj⟩
      exact ⟨o,ho,j,(agree o ho).symm.trans hj⟩
    · rintro ⟨o,ho,j,hj⟩
      exact ⟨o,ho,j,(agree o ho).trans hj⟩
  simp only [label,h]

private theorem project_eq (x : J → Address PK M S) (ops : List (Op Z J PK M S R C K))
    (v : State (Basis Z PK M S R)) :
    keep (marks x ops) v = Online.project (label x ops) none v := by
  ext ⟨z,d⟩
  have mem : (z,d) ∈ marks x ops ↔ hit x ops z := by
    simp only [marks,mem_biUnion,List.mem_toFinset,Call.marks,mem_frame_marks,
      hit]
  by_cases h : hit x ops z <;> simp [keep,mem,Online.project,label,h]

private theorem keep_later (x : J → Address PK M S) (f : Table PK M C S K)
    (c : Call Z J PK M S R C K) (ops : List (Op Z J PK M S R C K))
    (ret : ∀ o ∈ ops, Preserves c o.call) (v : State (Basis Z PK M S R)) :
    c.gate f (keep (marks x ops) v) = keep (marks x ops) (c.gate f v) := by
  rw [project_eq,project_eq]
  cases c with
  | g js p h =>
    exact Online.g_project p (label x ops) none
      (fun y z => label_eq x ops (fun o ho => ret o ho y z)) v
  | h js p h =>
    exact Online.h_project p f (label x ops) none
      (fun y z => label_eq x ops (fun o ho => ret o ho y z)) v

/-- Every simultaneous batch satisfying the port-level criterion is a
valid single layer for both programmed branches and every candidate tape. -/
theorem independent_of_lanes (pk : J → PK) (s : J → S) (f : Table PK M C S K)
    (ops : List (Op Z J PK M S R C K)) (lanes : Lanes ops) : Independent pk s f ops := by
  induction ops with
  | nil => trivial
  | cons op ops ih =>
    obtain ⟨head,tail⟩ := List.pairwise_cons.mp lanes
    cases ops with
    | nil => exact independent_single pk s f op
    | cons next rest =>
      obtain ⟨post,pre,_⟩ := head next (by simp)
      refine ⟨ih tail,?_⟩
      intro m v
      simp only [reference,prepare,post,pre,LinearIsometryEquiv.trans_apply,
        LinearIsometryEquiv.coe_refl,id_eq]
      exact keep_later (triples pk s m) f op.call (next :: rest)
        (fun o ho => (head o ho).2.2) v

end
end Frodo.Security.QuantumPuncture.Rewind.Batch

import SecurityProofs.Quantum.RewindGame

/-! Parallel layers for the transformed serial game. All lanes test their
addresses at the start of the layer. Between consecutive lanes, the reference
implementation preserves the projector for every still unqueried lane. -/
namespace Frodo.Security.QuantumPuncture.Rewind.Batch
open Rewind.Frame Public Serial Finset
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 400000
set_option maxRecDepth 5000
set_option synthInstance.maxSize 2000
set_option pp.maxSteps 350
variable {Z J PK M S R C K : Type} [Fintype Z] [Fintype J] [Fintype PK]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [Fintype R] [Nonempty R]
  [Fintype C] [Fintype K] [Nonempty K] [LinearOrder (Address PK M S)]

attribute [local instance 2000] Classical.typeDecidableEq

def prepare : List (Op Z J PK M S R C K) → Unitary (Basis Z PK M S R)
  | [] => LinearIsometryEquiv.refl ℂ _
  | op :: _ => op.before

def marks (x : J → Address PK M S) (ops : List (Op Z J PK M S R C K)) :=
  ops.toFinset.biUnion fun op => op.call.marks x

def reference (f : Table PK M C S K) (op : Op Z J PK M S R C K) :=
  (op.call.gate f).trans op.after

/-- The first preparation is outside the test. Every subsequent preparation
is part of the combined query operator. -/
def combine (gate : Op Z J PK M S R C K → Unitary (Basis Z PK M S R)) :
    List (Op Z J PK M S R C K) → Unitary (Basis Z PK M S R)
  | [] => LinearIsometryEquiv.refl ℂ _
  | op :: ops => ((gate op).trans (prepare ops)).trans (combine gate ops)

/-- A reference lane and the next preparation commute with the projector
for the union of the remaining marks, for every candidate message vector. -/
def Independent (pk : J → PK) (s : J → S) (f : Table PK M C S K) :
    List (Op Z J PK M S R C K) → Prop
  | [] => True
  | op :: ops => Independent pk s f ops ∧ ∀ (m : J → M) (v : State (Basis Z PK M S R)),
      let U := (reference f op).trans (prepare ops)
      let E := marks (triples pk s m) ops
      U (keep E v) = keep E (U v)

theorem independent_single (pk : J → PK) (s : J → S) (f : Table PK M C S K)
    (op : Op Z J PK M S R C K) : Independent pk s f [op] := by
  have e (v : State (Basis Z PK M S R)) : keep ∅ v = v := by ext i; simp [keep]
  simp [Independent, marks, e]

def probe (pk : J → PK) (s : J → S) (f : Table PK M C S K)
    (ops : List (Op Z J PK M S R C K)) : Probe (Basis Z PK M S R) J M where
  prepare := prepare ops
  reference := combine (reference f) ops
  candidates i := ops.toFinset.biUnion fun op => op.call.candidates pk s i
  cost := ops.length * occupancy pk s
  bound i := by
    apply card_biUnion_le.trans
    calc
      _ ≤ ∑ _ ∈ ops.toFinset, occupancy pk s :=
        sum_le_sum fun op _ => (Serial.probe pk s f op).bound i
      _ ≤ _ := by
        rw [sum_const,smul_eq_mul]
        exact Nat.mul_le_mul_right _ (List.toFinset_card_le ops)

theorem marks_eq (pk : J → PK) (s : J → S) (m : J → M) (f : Table PK M C S K)
    (ops : List (Op Z J PK M S R C K)) :
    ((probe pk s f ops).layer m).marked = marks (triples pk s m) ops := by
  ext i
  simp only [Probe.layer,probe,marks,mem_filter,mem_univ,true_and,mem_biUnion]
  constructor
  · rintro ⟨a,⟨op,hop,ha⟩,hm⟩
    refine ⟨op,hop,?_⟩
    rw [← Serial.marks_eq pk s m f op]
    exact mem_filter.mpr ⟨mem_univ _,a,ha,hm⟩
  · rintro ⟨op,hop,hi⟩
    rw [← Serial.marks_eq pk s m f op] at hi
    obtain ⟨a,ha,hm⟩ := (mem_filter.mp hi).2
    exact ⟨a,⟨op,hop,ha⟩,hm⟩

private theorem keep_subset {I : Type} [Fintype I] {E F : Finset I}
    (sub : E ⊆ F) (v : State I) : keep E (keep F v) = keep F v := by
  ext i
  by_cases h : i ∈ E
  · simp [keep,h,sub h]
  · simp [keep,h]

private theorem same (enc : Encrypt PK M R C) (t : Input J PK M R S C K) (b : Bool)
    (ops : List (Op Z J PK M S R C K)) (ok : Independent t.pk t.salt t.aux.1 ops)
    (v : State (Basis Z PK M S R)) :
    let E := marks (triples t.pk t.salt t.msg) ops
    combine (reference t.aux.1) ops (keep E v) =
      combine (fun op => (Serial.layer enc t b op).changed) ops (keep E v) := by
  induction ops generalizing v with
  | nil => rfl
  | cons op ops ih =>
    let x := triples t.pk t.salt t.msg
    let E := marks x (op :: ops)
    let U := (reference t.aux.1 op).trans (prepare ops)
    have front : op.call.marks x ⊆ E := by
      intro i hi
      exact mem_biUnion.mpr ⟨op,by simp,hi⟩
    have tail : marks x ops ⊆ E := by
      intro i hi
      obtain ⟨o,ho,h⟩ := mem_biUnion.mp hi
      exact mem_biUnion.mpr ⟨o,by simp [List.mem_toFinset.mp ho],h⟩
    have pass : reference t.aux.1 op (keep E v) = (Serial.layer enc t b op).changed (keep E v) := by
      have h := (Serial.layer enc t b op).same (keep E v)
      change reference t.aux.1 op (keep (op.call.marks x) (keep E v)) =
        (Serial.layer enc t b op).changed (keep (op.call.marks x) (keep E v)) at h
      rw [keep_subset front] at h
      exact h
    have comm : U (keep (marks x ops) (keep E v)) = keep (marks x ops) (U (keep E v)) :=
      ok.2 t.msg (keep E v)
    rw [keep_subset tail] at comm
    have later := ih ok.1 (U (keep E v))
    dsimp only at later
    rw [← comm] at later
    apply later.trans
    simp only [combine,LinearIsometryEquiv.trans_apply,U,pass]
    rfl

def layer (enc : Encrypt PK M R C) (t : Input J PK M R S C K) (b : Bool)
    (ops : List (Op Z J PK M S R C K)) (ok : Independent t.pk t.salt t.aux.1 ops) :
    Layer (Basis Z PK M S R) where
  prepare := prepare ops
  reference := combine (reference t.aux.1) ops
  changed := combine (fun op => (Serial.layer enc t b op).changed) ops
  marked := marks (triples t.pk t.salt t.msg) ops
  same := same enc t b ops ok

theorem layer_eq (enc : Encrypt PK M R C) (t : Input J PK M R S C K) (b : Bool)
    (ops : List (Op Z J PK M S R C K)) (ok : Independent t.pk t.salt t.aux.1 ops) :
    referenceOnly (layer enc t b ops ok) = (probe t.pk t.salt t.aux.1 ops).layer t.msg := by
  have eq := marks_eq t.pk t.salt t.msg t.aux.1 ops
  simp only [Probe.layer,probe] at eq
  simp only [referenceOnly,layer,Probe.layer,probe]
  congr 1
  exact eq.symm

theorem run_eq (enc : Encrypt PK M R C) (t : Input J PK M R S C K) (b : Bool)
    (ops : List (Op Z J PK M S R C K)) (ok : Independent t.pk t.salt t.aux.1 ops)
    (v : State (Basis Z PK M S R)) :
    run true [layer enc t b ops ok] v = run true (ops.map (Serial.layer enc t b)) v := by
  induction ops generalizing v with
  | nil => rfl
  | cons op ops ih =>
    have tail := ih ok.1 ((Serial.layer enc t b op).changed (op.before v))
    simp only [List.map_cons,run,ite_true] at tail ⊢
    exact tail

end
end Frodo.Security.QuantumPuncture.Rewind.Batch

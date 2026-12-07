import SecurityProofs.Quantum.MeasuredSparse
import SecurityProofs.Quantum.Figure5.ExtractGates
import Mathlib.Data.Finset.Sort

/-! Sparse storage of the compressed oracle. Translation from a full semantic
table is used only in the refinement proof. Updating an existing representation
and extracting a matching occupied address operate directly on its records. -/
namespace Frodo.Security.QuantumSparseStorage
open QuantumExtract QuantumDecapInstrument
set_option linter.unusedSectionVars false
variable {X Y : Type} [LinearOrder X]

abbrev Row (X Y : Type) := X × Option Y

def lookup (x : X) : List (Row X Y) → Option Y
  | [] => none
  | (a,b)::t => if x=a then b else lookup x t

/-- Keep the address ordering while replacing, inserting or deleting one cell. -/
def store (x : X) (v : Option Y) : List (Row X Y) → List (Row X Y)
  | [] => v.elim [] (fun y => [(x,some y)])
  | (a,b)::t =>
    if x<a then v.elim ((a,b)::t) (fun y => (x,some y)::(a,b)::t)
    else if x=a then v.elim t (fun y => (a,some y)::t)
    else (a,b)::store x v t

def ordered (l : List (Row X Y)) := l.Pairwise (fun a b => a.1 < b.1)

theorem lookup_absent (l : List (Row X Y)) (x : X) (absent : ∀ r ∈ l, r.1 ≠ x) :
    lookup x l=none := by
  induction l with
  | nil => rfl
  | cons a l ih =>
    have ne := absent a (by simp)
    simp [lookup,Ne.symm ne,ih (fun r hr => absent r (by simp [hr]))]

theorem lookup_store (l : List (Row X Y)) (sort : ordered l) (x : X) (v : Option Y) (a : X) :
    lookup a (store x v l) = if a=x then v else lookup a l := by
  induction l with
  | nil => cases v <;> simp [store,lookup]
  | cons r l ih =>
    obtain ⟨j,b⟩ := r
    have h := List.pairwise_cons.mp sort
    by_cases lt : x<j
    · have absent : lookup x ((j,b)::l) = none := lookup_absent _ _ (by
        intro r mem; rcases List.mem_cons.mp mem with rfl|mem
        · exact ne_of_gt lt
        · exact ne_of_gt (lt_trans lt (h.1 r mem)))
      cases v <;> by_cases eq : a=x <;> simp_all [store,lookup]
    · by_cases eq : x=j
      · subst j
        have absent : lookup x l = none := lookup_absent _ _ (fun r hr => ne_of_gt (h.1 r hr))
        cases v <;> by_cases e : a=x <;> simp_all [store,lookup]
      · rw [store,if_neg lt,if_neg eq]
        by_cases e : a=j
        · subst a; simp [lookup,Ne.symm eq]
        · simp [lookup,e,ih h.2]

theorem length_store (l : List (Row X Y)) (x : X) (v : Option Y) :
    (store x v l).length ≤ l.length+1 := by
  induction l with
  | nil => cases v <;> simp [store]
  | cons r l ih =>
    obtain ⟨a,b⟩ := r
    by_cases hj : x<a <;> by_cases eq : x=a <;> cases v <;> simp only [store,hj,eq,if_true,if_false,Option.elim,List.length_cons,List.length_nil,lt_irrefl] <;> omega

/-- Test records in address order and stop at the first successful re-encryption. -/
def scan (P : X → Y → Bool) : List (Row X Y) → Option X
  | [] => none
  | (x,b)::t => if b.elim false (P x) then some x else scan P t

def visits (P : X → Y → Bool) : List (Row X Y) → ℕ
  | [] => 0
  | (x,b)::t => 1 + if b.elim false (P x) then 0 else visits P t

theorem visits_le (P : X → Y → Bool) (l : List (Row X Y)) : visits P l ≤ l.length := by
  induction l with
  | nil => rfl
  | cons r l ih => obtain ⟨x,b⟩ := r; unfold visits; split <;> simp_all <;> omega

theorem scan_none (l : List (Row X Y)) (P : X → Y → Bool) :
    scan P l=none ↔ ∀ r∈l, r.2.elim false (P r.1)=false := by
  induction l with
  | nil => simp [scan]
  | cons r l ih =>
    obtain ⟨x,b⟩ := r
    cases e : b.elim false (P x) <;> simp [scan,e,ih]

theorem scan_some (l : List (Row X Y)) (sort : ordered l) (P : X → Y → Bool) (x : X)
    (found : scan P l=some x) :
    (∃ b, (x,b)∈l ∧ b.elim false (P x)=true) ∧
    ∀ r∈l, r.2.elim false (P r.1)=true → x≤r.1 := by
  induction l with
  | nil => simp [scan] at found
  | cons r l ih =>
    obtain ⟨a,b⟩ := r
    have h := List.pairwise_cons.mp sort
    cases e : b.elim false (P a) with
    | true =>
      have ax : a=x := Option.some.inj (by simpa [scan,e] using found); subst x
      refine ⟨⟨b,by simp,e⟩,?_⟩
      intro r hr _
      rcases List.mem_cons.mp hr with rfl|hr
      · exact le_rfl
      · exact (h.1 r hr).le
    | false =>
      have f := ih h.2 (by simpa [scan,e] using found)
      obtain ⟨c,hc,hp⟩ := f.1
      refine ⟨⟨c,by simp [hc],hp⟩,?_⟩
      intro r hr yes
      rcases List.mem_cons.mp hr with rfl|hr
      · simp [e] at yes
      · exact f.2 r hr yes

section Model
variable [Fintype X]

/-- Semantic normal form. Starting from the empty list, the sparse implementation
can instead use ordered single-cell updates. -/
noncomputable def rows (db : X → Option Y) : List (Row X Y) :=
  ((Sparse.live db).sort (·≤·)).map fun x => (x,db x)

@[simp] theorem rows_length (db : X → Option Y) : (rows db).length=(Sparse.live db).card := by
  simp [rows]

theorem rows_mem (db : X → Option Y) (x : X) (b : Option Y) :
    (x,b)∈rows db ↔ db x≠none ∧ db x=b := by
  simp [rows,Sparse.live]

theorem rows_ordered (db : X → Option Y) : ordered (rows db) := by
  have h := (Sparse.live db).sortedLT_sort
  simpa [ordered,rows,List.pairwise_map] using! h.pairwise

theorem scan_correct (db : X → Option Y) (P : X → Y → Bool) (S : X → Finset Y)
    (agree : ∀ x y, (P x y=true ↔ y∈S x)) :
    scan P (rows db)=extraction S db := by
  classical
  let hits := Finset.univ.filter fun x => inFiber (S x) (db x)
  have hit (x : X) : x∈hits ↔ (db x).elim false (P x)=true := by
    unfold hits
    erw [Finset.mem_filter]
    cases h : db x <;> simp [h,inFiber,agree]
  change _ = first hits
  cases r : scan P (rows db) with
  | none =>
    have empty : hits=∅ := by
      apply Finset.eq_empty_iff_forall_notMem.mpr
      intro x hx
      have yes := (hit x).mp hx
      have ne : db x≠none := by intro e; simp [e] at yes
      have no := (scan_none _ _).mp r (x, db x) ((rows_mem ..).mpr ⟨ne,rfl⟩)
      simp_all
    simp [empty,first]
  | some x =>
    have h := scan_some _ (rows_ordered db) P x r
    obtain ⟨b,hb,yes⟩ := h.1
    have rb := (rows_mem ..).mp hb
    have hx := (hit x).mpr (rb.2.symm ▸ yes)
    have ne : hits.Nonempty := ⟨x,hx⟩
    rw [first,dif_pos ne]; congr 1; apply le_antisymm
    · have hy := (hit _).mp (hits.min'_mem ne)
      have nb : db (hits.min' ne) ≠ none := by intro e; simp [e] at hy
      exact h.2 (_,_) ((rows_mem db _ _).mpr ⟨nb,rfl⟩) hy
    · exact hits.min'_le _ hx
end Model

end Frodo.Security.QuantumSparseStorage

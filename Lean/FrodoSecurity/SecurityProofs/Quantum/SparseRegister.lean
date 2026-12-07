import SecurityProofs.Quantum.SparseStorage
import SecurityProofs.Quantum.SparsePreparation

/-! Reversible single-cell access and counted extraction on canonical sparse records. -/
namespace Frodo.Security.QuantumSparseStorage
open QuantumExtract QuantumDecapInstrument
set_option linter.unusedSectionVars false
variable {X Y : Type} [LinearOrder X]

/-- Every occupied address has one record, in increasing address order. -/
def Canonical (l : List (Row X Y)) : Prop := ordered l ∧ ∀ r∈l, r.2 ≠ none

theorem lookup_mem (l : List (Row X Y)) (h : ordered l) (x : X) (b : Option Y)
    (hr : (x,b)∈l) : lookup x l = b := by
  induction l with
  | nil => simp at hr
  | cons r t ih =>
    obtain ⟨a,c⟩ := r
    obtain eq|mem := List.mem_cons.mp hr
    · cases eq; simp [lookup]
    · have ht := List.pairwise_cons.mp h
      have ne : x≠a := ne_of_gt (ht.1 _ mem)
      simp [lookup,ne,ih ht.2 mem]

theorem mem_store {l : List (Row X Y)} {x : X} {v : Option Y} {r : Row X Y}
    (mem : r∈store x v l) : (r.1=x ∧ r.2=v ∧ v≠none) ∨ r∈l := by
  induction l with
  | nil =>
    cases v <;> simp_all [store]
  | cons s t ih =>
    obtain ⟨a,b⟩ := s
    by_cases lt : x<a
    · cases v <;> simp_all [store]; rcases mem with rfl|hm <;> simp_all
    · by_cases eq : x=a
      · subst a; cases v <;> simp_all [store]; rcases mem with rfl|hm <;> simp_all
      · rw [store,if_neg lt,if_neg eq] at mem
        rcases List.mem_cons.mp mem with rfl|m
        · exact Or.inr (by simp)
        · rcases ih m with e|e
          · exact Or.inl e
          · exact Or.inr (by simp [e])

theorem store_canonical (l : List (Row X Y)) (h : Canonical l) (x : X) (v : Option Y) :
    Canonical (store x v l) := by
  refine ⟨?_,fun r mem => ?_⟩
  · induction l with
    | nil => cases v <;> simp [store,ordered]
    | cons r t ih =>
      obtain ⟨a,b⟩ := r
      have hs := List.pairwise_cons.mp h.1
      have ht : Canonical t := ⟨hs.2,fun r m => h.2 r (by simp [m])⟩
      by_cases lt : x<a
      · cases v with
        | none => simpa [store,lt] using h.1
        | some y =>
          rw [store,if_pos lt]; change ordered ((x,some y)::(a,b)::t)
          apply List.pairwise_cons.mpr
          refine ⟨?_,h.1⟩
          intro r m; rcases List.mem_cons.mp m with rfl|m
          · exact lt
          · exact lt_trans lt (hs.1 _ m)
      · by_cases eq : x=a
        · subst a
          cases v with
          | none => simpa [store,ordered] using hs.2
          | some y => simpa [store,ordered,List.pairwise_cons] using hs
        · rw [store,if_neg lt,if_neg eq]
          apply List.pairwise_cons.mpr
          refine ⟨?_,ih ht⟩
          intro r m
          rcases mem_store m with ⟨e,_,_⟩|e
          · change a<r.1; rw [e]; exact lt_of_le_of_ne (le_of_not_gt lt) (Ne.symm eq)
          · exact hs.1 r e
  · rcases mem_store mem with ⟨_,e,ne⟩|e
    · simpa [e] using ne
    · exact h.2 _ e

abbrev Register (X Y : Type) [LinearOrder X] := {l : List (Row X Y) // Canonical l}

def empty : Register X Y := ⟨[],by simp [Canonical,ordered]⟩

def write (r : Register X Y) (x : X) (v : Option Y) : Register X Y :=
  ⟨store x v r.val,store_canonical r.val r.property x v⟩

def decode (r : Register X Y) (x : X) : Option Y := lookup x r.val

@[simp] theorem decode_write (r : Register X Y) (x : X) (v : Option Y) :
    decode (write r x v) = Function.update (decode r) x v := by
  funext a
  simp [decode,write,lookup_store _ r.property.1,Function.update_apply]

section Model
variable [Fintype X]

noncomputable def encode (db : X → Option Y) : Register X Y := ⟨rows db,rows_ordered db,by
  rintro ⟨x,b⟩ m; have h := (rows_mem db x b).mp m; simpa [←h.2] using h.1⟩

@[simp] theorem decode_encode (db : X → Option Y) : decode (encode db) = db := by
  funext a
  by_cases h : db a=none
  · rw [h]; apply lookup_absent
    rintro ⟨x,b⟩ m e; change x=a at e; subst x; exact ((rows_mem db a b).mp m).1 h
  · exact lookup_mem _ (rows_ordered db) a (db a) ((rows_mem ..).mpr ⟨h,rfl⟩)

private theorem key_mem (r : Register X Y) (x : X) : x∈r.val.map Prod.fst ↔ decode r x≠none := by
  constructor
  · intro h; obtain ⟨⟨a,b⟩,m,rfl⟩ := List.mem_map.mp h
    change lookup a r.val≠none
    rw [lookup_mem _ r.property.1 a b m]; exact r.property.2 _ m
  · contrapose!
    exact fun h => lookup_absent _ _ (fun s m e => h (List.mem_map.mpr ⟨s,m,e⟩))

private theorem replay_keys (r : Register X Y) :
    (r.val.map Prod.fst).map (fun x => (x,decode r x)) = r.val := by
  rw [List.map_map]
  conv_rhs => rw [← List.map_id r.val]
  apply List.map_congr_left
  rintro ⟨x,b⟩ m; exact Prod.ext rfl (lookup_mem _ r.property.1 _ _ m)

theorem decode_injective : Function.Injective (decode (X:=X) (Y:=Y)) := by
  intro r s e
  have keys : r.val.map Prod.fst = s.val.map Prod.fst := by
    apply List.SortedLT.eq_of_mem_iff
    · apply List.Pairwise.sortedLT
      simpa [ordered,List.pairwise_map] using r.property.1
    · apply List.Pairwise.sortedLT
      simpa [ordered,List.pairwise_map] using s.property.1
    · intro a; rw [key_mem,key_mem,e]
  apply Subtype.ext
  calc r.val = _ := (replay_keys r).symm
       _ = _ := by rw [keys,e]
       _ = s.val := replay_keys s

noncomputable def tableEquiv : (X → Option Y) ≃ Register X Y where
  toFun := encode
  invFun := decode
  left_inv := decode_encode
  right_inv r := decode_injective (decode_encode (decode r))

@[simp] theorem encode_empty : encode (fun _ : X => (none : Option Y)) = empty := by
  apply decode_injective; rw [decode_encode]; rfl

theorem encode_update (db : X → Option Y) (x : X) (v : Option Y) :
    encode (Function.update db x v) = write (encode db) x v := by
  apply decode_injective; rw [decode_encode,decode_write,decode_encode]

/-- Isolate the addressed cell by deleting its record and returning its old
value. Both directions traverse only the records in their sparse input. -/
abbrev Without (x : X) (Y : Type) := {r : Register X Y // decode r x = none}

def splitCell (x : X) : Register X Y ≃ Without x Y × Option Y where
  toFun r := (⟨write r x none,by simp⟩,decode r x)
  invFun s := write s.1.val x s.2
  left_inv r := by apply decode_injective; simp [Function.update_idem]
  right_inv := by
    rintro ⟨⟨r,h⟩,y⟩
    apply Prod.ext
    · apply Subtype.ext; apply decode_injective; simp [Function.update_idem,← h]
    · simp

noncomputable instance [Fintype Y] : Fintype (Register X Y) := Fintype.ofEquiv _ tableEquiv
noncomputable instance (x : X) [Fintype Y] : Fintype (Without x Y) := by
  classical exact Fintype.ofFinite _

open QuantumPuncture QuantumChallengeCell in
/-- Single-cell operation in the sparse basis. Split, act on the extracted
cell register, and undo the split. The remainder is carried through untouched. -/
noncomputable def sparseCell [Fintype Y] (x : X) (U : Unitary (Option Y)) : Unitary (Register X Y) :=
  let e := LinearIsometryEquiv.piLpCongrLeft 2 ℂ ℂ (splitCell (Y:=Y) x)
  (e.trans (act (fun _ => U))).trans e.symm

open QuantumPuncture in
theorem sparseCell_at [Fintype Y] (x : X) (U : Unitary (Option Y))
    (v : State (Register X Y)) (r : Register X Y) :
    sparseCell x U v r = ∑ o, matrixEntry U (decode r x) o * v (write r x o) := by
  classical
  simp only [sparseCell,LinearIsometryEquiv.trans_apply,LinearIsometryEquiv.piLpCongrLeft_symm]
  change U ((WithLp.equiv 2 _).symm (fun y => v (write (write r x none) x y))) (decode r x) = _
  rw [matrix_action]
  apply Finset.sum_congr rfl
  intro o _
  apply congrArg (matrixEntry U (decode r x) o * ·)
  change v (write (write r x none) x o) = v (write r x o)
  apply congrArg (fun r => v r)
  apply decode_injective
  simp [Function.update_idem]

open QuantumPuncture in
/-- The implemented sparse register operation exactly realizes the dense gate.
Taking U = decompress gives the single-cell coherent decompression. -/
theorem sparseCell_refines [Fintype Y] [Nonempty Y] (x : X) (U : Unitary (Option Y))
    (v : State (Register X Y)) (db : X → Option Y) :
    sparseCell x U v (encode db) =
      QuantumChallengeCell.cellGate x U ((WithLp.equiv 2 _).symm (fun d => v (encode d))) db := by
  rw [sparseCell_at,QuantumChallengeCell.cellGate_at]
  simp only [decode_encode,WithLp.equiv_symm_apply,PiLp.toLp_apply]
  apply Finset.sum_congr rfl
  intro o _
  apply congrArg (matrixEntry U (db x) o * ·)
  apply congrArg (fun r => v r)
  apply decode_injective
  rw [decode_write,decode_encode,decode_encode]
  funext i; by_cases e : i=x <;> simp [Function.update_apply,e]

theorem split_workspace (r : Register X Y) (x : X) (o : Option Y) :
    (write r x o).val.length ≤ r.val.length+1 := length_store _ _ _

end Model

/-- Fixed-size basis storage for states supported on q occupied cells. Each
slot is a tag and a single address/value record. -/
def slots (q : ℕ) : {r : Register X Y // r.val.length ≤ q} ↪ (Fin q → Option (Row X Y)) where
  toFun r i := r.val.val[i.val]?
  inj' := by
    intro r s eq
    apply Subtype.ext; apply Subtype.ext; apply List.ext_getElem?
    intro i
    by_cases lt : i<q
    · exact congrFun eq ⟨i,lt⟩
    · rw [List.getElem?_eq_none (by omega : r.val.val.length ≤ i),
          List.getElem?_eq_none (by omega : s.val.val.length ≤ i)]

end Frodo.Security.QuantumSparseStorage

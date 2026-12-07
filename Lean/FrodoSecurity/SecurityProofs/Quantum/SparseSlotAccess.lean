import SecurityProofs.Quantum.SparseReversible
import SecurityProofs.Quantum.SparseHadamardIndex

/-! Reversible split and recombination of a bounded sparse address table.
Two clean Boolean computations move the records into the new representation
and erase the old one. The inverse uses the very same gates backwards. -/
namespace Frodo.Security.QuantumSparseStorage.SlotGates
open NormalForm.BitCircuit Reversible
set_option linter.unusedSectionVars false
set_option maxRecDepth 5000
variable {X Y : Type} {a b q : ℕ} [LinearOrder X]

abbrev TableBits (q a b : ℕ) := Fin q × Slot a b
abbrev PartBits (q a b : ℕ) := Val b ⊕ TableBits q a b

def packed (q : ℕ) (cx : Address X a) (cy : Y→BitVec b) (r : Register X Y) : TableBits q a b→Bool :=
  fun i => row cx cy r.val[i.1.val]? i.2

def splitFormula (q a b : ℕ) : PartBits q a b → Expr (Wires q a b)
  | .inl k => lookupBit (keyWire q a b) k q (readWire q a b)
  | .inr p => storeBit (keyWire q a b) (fun _=>.bit false) p.2 p.1 (readWire q a b)

def mergeFormula (q a b : ℕ) : TableBits q a b→Expr (Wires q a b) :=
  fun p => storeBit (keyWire q a b) (valWire q a b) p.2 p.1 (readWire q a b)

def splitFn (key : Fin a→Bool) (tab : TableBits q a b→Bool) : PartBits q a b→Bool :=
  fun i => (splitFormula q a b i).eval (Sum.elim key (Sum.elim (fun _=>false) tab))

def mergeFn (key : Fin a→Bool) (part : PartBits q a b→Bool) : TableBits q a b→Bool :=
  fun i => (mergeFormula q a b i).eval (Sum.elim key part)

theorem splitFn_correct (cx : Address X a) (cy : Y→BitVec b) (x : X) (r : Register X Y) (cap : r.val.length≤q) :
    splitFn (wires (cx.encode x)) (packed q cx cy r) =
      Sum.elim (value cy (decode r x)) (packed q cx cy (write r x none)) := by
  have zz (i : Val b) : value cy none i = false := by cases i <;> rfl
  have e : (Sum.elim (wires (cx.encode x)) (Sum.elim (fun _ : Val b=>false) (packed q cx cy r))) =
      source cx cy x none r.val := by funext i; rcases i with i|(j|k) <;> first | rfl | exact (zz j).symm
  funext i
  rcases i with j|⟨i,j⟩
  · change (lookupBit _ _ _ _).eval _ = _
    rw [e]; exact congrFun (lookupCircuit_eval cx cy x none r.val cap) j
  · change (storeBit _ _ _ _ _).eval _ = _
    rw [e]
    have readW (n : ℕ) (k : Slot a b) : (readWire q a b n k).eval (source cx cy x none r.val) = row cx cy r.val[n]? k := by
      by_cases h : n<q
      · simp [readWire,h,Expr.eval,source]
      · rw [List.getElem?_eq_none (by omega)]; rcases k with _|(i|k) <;> simp [readWire,h,Expr.eval,row]
    exact storeBit_eval (source cx cy x none r.val) cx cy x none r.val (keyWire q a b) (fun _=>.bit false) (readWire q a b) (fun _=>rfl) (fun k=>(zz k).symm) readW j i

theorem mergeFn_correct (cx : Address X a) (cy : Y→BitVec b) (x : X) (o : Option Y) (r : Register X Y)
    (cap : r.val.length≤q) :
    mergeFn (wires (cx.encode x)) (Sum.elim (value cy o) (packed q cx cy r)) =
      packed q cx cy (write r x o) := storeCircuit_eval q cx cy x o r.val cap

private def xorAt (x y : ι→Bool) : ι→Bool := fun i => x i ^^ y i

/-- A clean compute–copy–uncompute operation on each output bit. -/
def copied (F : O→Expr I) (input : I→Bool) (dst : O→Bool) : O→Bool := fun i =>
  ((clean (F i)).eval input (dst i,(layout (F i)).zero)).1

theorem copied_eval (F : O→Expr I) (input : I→Bool) (dst : O→Bool) :
    copied F input dst = xorAt dst (fun i => (F i).eval input) := by
  funext i; simp [copied,clean_eval,xorAt]

/-- Input wires supply the public address. First compute the split output into
a second bank; then use the merge computation to clear the old bank. -/
def splitPass (key : Fin a→Bool) : Equiv.Perm ((TableBits q a b→Bool) × (PartBits q a b→Bool)) :=
  let flip := fun s : (TableBits q a b→Bool) × (PartBits q a b→Bool) =>
    (s.1,copied (splitFormula q a b) (Sum.elim key (Sum.elim (fun _=>false) s.1)) s.2)
  let cancel : Function.Involutive flip := by
    rintro ⟨t,p⟩; apply Prod.ext
    · rfl
    · funext i; simp [flip,copied_eval,xorAt]
  ⟨flip,flip,cancel,cancel⟩

def mergePass (key : Fin a→Bool) : Equiv.Perm ((TableBits q a b→Bool) × (PartBits q a b→Bool)) :=
  let flip := fun s : (TableBits q a b→Bool) × (PartBits q a b→Bool) =>
    (copied (mergeFormula q a b) (Sum.elim key s.2) s.1,s.2)
  let cancel : Function.Involutive flip := by
    rintro ⟨t,p⟩; apply Prod.ext
    · funext i; simp [flip,copied_eval,xorAt]
    · rfl
  ⟨flip,flip,cancel,cancel⟩

def move (key : Fin a→Bool) : Equiv.Perm ((TableBits q a b→Bool) × (PartBits q a b→Bool)) :=
  (splitPass key).trans (mergePass key)

private theorem deleted_le (x : X) (l : List (Row X Y)) : (store x none l).length ≤ l.length := by
  induction l with
  | nil => rfl
  | cons r t ih =>
    obtain ⟨z,y⟩ := r
    by_cases h : x<z <;> by_cases e : x=z <;> simp [store,h,e,ih]

private theorem restore [Fintype X] (x : X) (r : Register X Y) :
    write (write r x none) x (decode r x)=r := by apply decode_injective; simp [Function.update_idem]

theorem move_correct [Fintype X] (cx : Address X a) (cy : Y→BitVec b) (x : X) (r : Register X Y)
    (cap : r.val.length≤q) :
    move (wires (cx.encode x)) (packed q cx cy r,fun _=>false) =
      (fun _=>false,Sum.elim (value cy (decode r x)) (packed q cx cy (write r x none))) := by
  let key := wires (cx.encode x)
  let t := packed q cx cy r
  let part := Sum.elim (value cy (decode r x)) (packed q cx cy (write r x none))
  have e : splitFn key t=part := splitFn_correct cx cy x r cap
  have m : mergeFn key part=t := by
    rw [show part=Sum.elim (value cy (decode r x)) (packed q cx cy (write r x none)) from rfl,
      mergeFn_correct cx cy x _ _ ((deleted_le x r.val).trans cap),restore]
  have f : splitPass key (t,fun _=>false)=(t,part) := by
    refine Prod.ext ?_ ?_
    · rfl
    funext i
    change copied _ _ _ i = _
    rw [copied_eval]; change (false ^^ (splitFn key t i)) = part i
    rw [e]; simp
  change mergePass key (splitPass key (t,fun _=>false)) = _
  rw [f]; refine Prod.ext ?_ ?_
  swap
  · rfl
  funext i
  change copied _ _ _ i = _
  rw [copied_eval]; change (t i ^^ mergeFn key part i)=false
  rw [m]; simp

/-- After a cell gate changes the payload, inverse routing restores the
updated canonical register. One spare slot covers an initially absent cell. -/
theorem reverse_correct [Fintype X] (cx : Address X a) (cy : Y→BitVec b) (x : X) (r : Register X Y)
    (o : Option Y) (cap : r.val.length+1≤q) :
    (move (wires (cx.encode x))).symm (fun _=>false,
        Sum.elim (value cy o) (packed q cx cy (write r x none))) =
      (packed q cx cy (write r x o),fun _=>false) := by
  apply (move (wires (cx.encode x))).injective
  rw [Equiv.apply_symm_apply,move_correct cx cy x (write r x o) ((length_store ..).trans cap)]
  have e : write (write r x o) x none = write r x none := by
    apply decode_injective; simp [Function.update_idem]
  simp [e,decode_write]

end Frodo.Security.QuantumSparseStorage.SlotGates

import SecurityProofs.Quantum.SparseRegister
import SecurityProofs.PKE.Theorem4BitCircuit

/-! Finite Boolean circuitry for padded sorted-table storage. Inputs comprise
the addressed key, proposed optional value, and q fixed slots; all wire
indices depend only on public widths and the slot number. -/
namespace Frodo.Security.QuantumSparseStorage.SlotGates
open NormalForm.BitCircuit
set_option linter.unusedSectionVars false
set_option maxRecDepth 5000
variable {I X Y : Type} {a b : ℕ} [LinearOrder X]

abbrev Val (b : ℕ) := Unit ⊕ Fin b
abbrev Slot (a b : ℕ) := Unit ⊕ (Fin a ⊕ Val b)
abbrev Wires (q a b : ℕ) := Fin a ⊕ (Val b ⊕ (Fin q × Slot a b))

structure Address (X : Type) [LinearOrder X] (a : ℕ) where
  encode : X → BitVec a
  order : ∀ x y, (encode x).ult (encode y) = decide (x<y)

def indexAddress (a : ℕ) : Address (Fin (2^a)) a := ⟨BitVec.ofFin,fun _ _ => rfl⟩

def value (cy : Y → BitVec b) (o : Option Y) : Val b → Bool
  | .inl _ => o.isSome
  | .inr i => o.elim false (fun y => (cy y).getLsbD i)

def row (cx : Address X a) (cy : Y → BitVec b) (o : Option (Row X Y)) : Slot a b → Bool
  | .inl _ => o.isSome
  | .inr (.inl i) => o.elim false (fun r => (cx.encode r.1).getLsbD i)
  | .inr (.inr i) => o.elim false (fun r => value cy r.2 i)

def source (cx : Address X a) (cy : Y → BitVec b) (x : X) (v : Option Y) (l : List (Row X Y)) :
    Wires q a b → Bool :=
  Sum.elim (wires (cx.encode x)) (Sum.elim (value cy v) (fun i => row cx cy l[i.1.val]? i.2))

def mux (f x y : Expr I) := Expr.lut (fun c b d => if c then b else d) f x y

@[simp] theorem eval_mux (σ : I→Bool) (c x y : Expr I) :
    (mux c x y).eval σ = if c.eval σ then x.eval σ else y.eval σ := rfl

/-- Ripple borrow with bits ordered from least to most significant. -/
def ge (u v : Fin a → Expr I) : ℕ → Expr I
  | 0 => .bit true
  | n+1 => if h : n<a then .lut (fun x y c => Bool.atLeastTwo x (!y) c) (u ⟨n,h⟩) (v ⟨n,h⟩) (ge u v n)
            else ge u v n

def ltBit (u v : Fin a → Expr I) := Expr.lut (fun b _ _ => !b) (ge u v a) (.bit false) (.bit false)

private theorem ge_eval (σ : I→Bool) (u v : Fin a → Expr I) (x y : BitVec a)
    (hu : ∀ i, (u i).eval σ = x.getLsbD i) (hv : ∀ i, (v i).eval σ = y.getLsbD i)
    (n : ℕ) (hn : n≤a) : (ge u v n).eval σ = BitVec.carry n x (~~~y) true := by
  induction n with
  | zero => simp [ge,Expr.eval,BitVec.carry_zero]
  | succ n ih =>
    have h : n<a := by omega
    simp [ge,h,Expr.eval,hu,hv,ih (by omega),BitVec.carry_succ,BitVec.getLsbD_not]

theorem lt_eval (σ : I→Bool) (u v : Fin a → Expr I) (x y : X) (cx : Address X a)
    (hu : ∀ i, (u i).eval σ = (cx.encode x).getLsbD i) (hv : ∀ i, (v i).eval σ = (cx.encode y).getLsbD i) :
    (ltBit u v).eval σ = decide (x<y) := by
  rw [←cx.order,BitVec.ult_eq_not_carry]; exact congrArg (!·) (ge_eval σ u v _ _ hu hv a le_rfl)

theorem lt_size (u v : Fin a → Expr I) (hu : ∀i, (u i).size=0) (hv : ∀i, (v i).size=0) :
    (ltBit u v).size≤a+1 := by
  have bound (n : ℕ) : (ge u v n).size≤n := by
    induction n with
    | zero => rfl
    | succ n ih => rw [ge]; split <;> simp_all [Expr.size,hu,hv]; omega
  simp only [ltBit,Expr.size,add_zero]; exact Nat.add_le_add_right (bound a) 1

abbrev Reader (I : Type) (a b : ℕ) := ℕ → Slot a b → Expr I
def next (r : Reader I a b) : Reader I a b := fun i => r (i+1)
def addressBits (r : Reader I a b) : Fin a → Expr I := fun i => r 0 (.inr (.inl i))
def newRow (x : Fin a→Expr I) (v : Val b→Expr I) : Slot a b → Expr I
  | .inl _ => .bit true
  | .inr (.inl i) => x i
  | .inr (.inr i) => v i

/-- Compute a single public output coordinate of insert/replace/delete.
An empty tail consists of zero-valued slots by the padding convention. -/
def storeBit (x : Fin a → Expr I) (v : Val b → Expr I) (k : Slot a b) :
    ℕ → Reader I a b → Expr I
  | 0,r =>
    let put := newRow x v k
    let old := r 0 k
    mux (r 0 (.inl ())) (mux (ltBit x (addressBits r))
      (mux (v (.inl ())) put old)
      (mux (ltBit (addressBits r) x) old (mux (v (.inl ())) put (r 1 k))))
      (mux (v (.inl ())) put (.bit false))
  | i+1,r =>
    mux (r 0 (.inl ())) (mux (ltBit x (addressBits r))
      (mux (v (.inl ())) (r i k) (r (i+1) k))
      (mux (ltBit (addressBits r) x) (storeBit x v k i (next r))
        (mux (v (.inl ())) (r (i+1) k) (r (i+2) k)))) (.bit false)

private theorem empty_bit (cx : Address X a) (cy : Y→BitVec b) (k : Slot a b) :
    row cx cy none k=false := by rcases k with _|(k|k) <;> rfl

@[simp] private theorem present (cx : Address X a) (cy : Y→BitVec b) (s : Row X Y) :
    row cx cy (some s) (.inl ())=true := rfl
@[simp] private theorem hasVal (cy : Y→BitVec b) (o : Option Y) : value cy o (.inl ()) = o.isSome := rfl

private theorem fresh_bit (σ : I→Bool) (cx : Address X a) (cy : Y→BitVec b)
    (x : X) (y : Y) (xx : Fin a→Expr I) (vv : Val b→Expr I)
    (hx : ∀i,(xx i).eval σ=(cx.encode x).getLsbD i) (hv : ∀i,(vv i).eval σ=value cy (some y) i) (k : Slot a b) :
    (newRow xx vv k).eval σ = row cx cy (some (x,some y)) k := by
  rcases k with _|(k|k)
  · rfl
  · exact hx k
  · exact hv k

theorem storeBit_eval (σ : I→Bool) (cx : Address X a) (cy : Y→BitVec b)
    (x : X) (v : Option Y) (l : List (Row X Y)) (xx : Fin a→Expr I) (vv : Val b→Expr I)
    (r : Reader I a b) (hx : ∀i,(xx i).eval σ=(cx.encode x).getLsbD i)
    (hv : ∀i,(vv i).eval σ=value cy v i) (hr : ∀i k,(r i k).eval σ=row cx cy l[i]? k)
    (k : Slot a b) (i : ℕ) :
    (storeBit xx vv k i r).eval σ = row cx cy (store x v l)[i]? k := by
  induction i generalizing l r with
  | zero =>
    cases l with
    | nil =>
      cases v with
      | none => simp [storeBit,hr,hv,store,empty_bit,Expr.eval]
      | some y =>
        simp only [storeBit,eval_mux,hr,List.getElem?_nil,empty_bit,Bool.false_eq_true,if_false,hv]
        exact fresh_bit σ cx cy x y xx vv hx hv k
    | cons s t =>
      rcases s with ⟨j,bj⟩
      have hj (i : Fin a) : ((addressBits r) i).eval σ=(cx.encode j).getLsbD i := hr 0 _
      have e₁ := lt_eval σ xx (addressBits r) x j cx hx hj
      have e₂ := lt_eval σ (addressBits r) xx j x cx hj hx
      rcases lt_trichotomy x j with lt|eq|gt
      · have ng := not_lt_of_gt lt; have ne := ne_of_lt lt
        cases v with
        | none => simp [storeBit,hr,hv,store,lt,ng,ne,e₁,e₂,empty_bit]
        | some y => simp [storeBit,hr,hv,store,lt,ng,ne,e₁,e₂,fresh_bit σ cx cy x y xx vv hx hv,empty_bit]
      · subst j
        cases v with
        | none => simp [storeBit,hr,hv,store,e₁,e₂,empty_bit]
        | some y => simp [storeBit,hr,hv,store,e₁,e₂,fresh_bit σ cx cy x y xx vv hx hv,empty_bit]
      · have nl := not_lt_of_gt gt; have ne := ne_of_gt gt
        cases v <;> simp [storeBit,hr,hv,store,gt,nl,ne,e₁,e₂,empty_bit]
  | succ i ih =>
    cases l with
    | nil => cases v <;> simp [storeBit,hr,store,empty_bit,Expr.eval]
    | cons s t =>
      rcases s with ⟨j,bj⟩
      have hj (m : Fin a) : ((addressBits r) m).eval σ=(cx.encode j).getLsbD m := hr 0 _
      have e₁ := lt_eval σ xx (addressBits r) x j cx hx hj
      have e₂ := lt_eval σ (addressBits r) xx j x cx hj hx
      have tail := ih t (next r) (fun n k => hr (n+1) k)
      rcases lt_trichotomy x j with lt|eq|gt
      · have ng := not_lt_of_gt lt; have ne := ne_of_lt lt
        cases v <;> simp [storeBit,hr,hv,store,lt,ng,ne,e₁,e₂,empty_bit,Expr.eval]
      · subst j; cases v <;> simp [storeBit,hr,hv,store,e₁,e₂,empty_bit,Expr.eval,Nat.add_assoc]
      · have nl := not_lt_of_gt gt; have ne := ne_of_gt gt
        cases v <;> simp [storeBit,hr,hv,store,gt,nl,ne,e₁,e₂,tail,empty_bit,Expr.eval]

end Frodo.Security.QuantumSparseStorage.SlotGates

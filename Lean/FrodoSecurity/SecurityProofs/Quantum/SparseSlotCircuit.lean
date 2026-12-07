import SecurityProofs.Quantum.SparseSlotGates

namespace Frodo.Security.QuantumSparseStorage.SlotGates
open NormalForm.BitCircuit
set_option linter.unusedSectionVars false
variable {I X Y : Type} {a b q : ℕ} [LinearOrder X]

def readWire (q a b : ℕ) : Reader (Wires q a b) a b := fun i k =>
  if h : i<q then .var (.inr (.inr (⟨i,h⟩,k))) else .bit false

def keyWire (q a b : ℕ) (i : Fin a) : Expr (Wires q a b) := .var (.inl i)
def valWire (q a b : ℕ) (i : Val b) : Expr (Wires q a b) := .var (.inr (.inl i))

def lookupBit (key : Fin a → Expr I) (k : Val b) : ℕ → Reader I a b → Expr I
  | 0,_ => .bit false
  | n+1,r =>
    let eq := Expr.lut (fun live lt gt => live && !(lt || gt)) (r 0 (.inl ()))
      (ltBit key (addressBits r)) (ltBit (addressBits r) key)
    mux eq (r 0 (.inr (.inr k))) (lookupBit key k n (next r))

private theorem value_none (cy : Y→BitVec b) (k : Val b) : value cy none k=false := by cases k <;> rfl
private theorem row_none (cx : Address X a) (cy : Y→BitVec b) (k : Slot a b) : row cx cy none k=false := by
  rcases k with _|(k|k) <;> rfl

private theorem lookup_loop (σ : I→Bool) (cx : Address X a) (cy : Y→BitVec b) (x : X)
    (l : List (Row X Y)) (key : Fin a→Expr I) (r : Reader I a b)
    (hk : ∀i,(key i).eval σ=(cx.encode x).getLsbD i)
    (hr : ∀i k,(r i k).eval σ=row cx cy l[i]? k)
    (k : Val b) (n : ℕ) (bound : l.length≤n) :
    (lookupBit key k n r).eval σ=value cy (lookup x l) k := by
  induction n generalizing l r with
  | zero =>
    have empty : l=[] := by simpa using bound
    subst l; simp [lookupBit,lookup,value_none,Expr.eval]
  | succ n ih =>
    cases l with
    | nil =>
      have tail := ih [] (next r) (fun i k => hr (i+1) k) (by simp)
      simp [lookupBit,hr,Expr.eval,row_none,tail,value_none,lookup]
    | cons v l =>
      rcases v with ⟨j,bj⟩
      have hj (i : Fin a) : ((addressBits r) i).eval σ=(cx.encode j).getLsbD i := hr 0 _
      have e₁ := lt_eval σ key (addressBits r) x j cx hk hj
      have e₂ := lt_eval σ (addressBits r) key j x cx hj hk
      have tail := ih l (next r) (fun i k => hr (i+1) k) (by simpa using bound)
      rcases lt_trichotomy x j with lt|eq|gt
      · simp [lookupBit,hr,lookup,lt,not_lt_of_gt lt,ne_of_lt lt,e₁,e₂,Expr.eval,tail,row]
      · subst j; simp [lookupBit,hr,lookup,e₁,e₂,Expr.eval,row]
      · simp [lookupBit,hr,lookup,gt,not_lt_of_gt gt,ne_of_gt gt,e₁,e₂,Expr.eval,tail,row]

private theorem readWire_eval (cx : Address X a) (cy : Y→BitVec b) (x : X) (v : Option Y)
    (l : List (Row X Y)) (cap : l.length≤q) (i : ℕ) (k : Slot a b) :
    (readWire q a b i k).eval (source cx cy x v l) = row cx cy l[i]? k := by
  by_cases h : i<q
  · simp [readWire,h,Expr.eval,source]
  · rw [List.getElem?_eq_none (by omega),row_none]; simp [readWire,h,Expr.eval]

def storeCircuit (q m a b : ℕ) : Net (Wires q a b) (Fin m × Slot a b) :=
  .layer fun p => storeBit (keyWire q a b) (valWire q a b) p.2 p.1 (readWire q a b)

def lookupCircuit (q a b : ℕ) : Net (Wires q a b) (Val b) :=
  .layer fun k => lookupBit (keyWire q a b) k q (readWire q a b)

theorem storeCircuit_eval (m : ℕ) (cx : Address X a) (cy : Y→BitVec b)
    (x : X) (v : Option Y) (l : List (Row X Y)) (bound : l.length≤q) :
    (storeCircuit q m a b).eval (source cx cy x v l) = fun i => row cx cy (store x v l)[i.1.val]? i.2 := by
  funext i
  exact storeBit_eval _ _ _ _ _ _ _ _ _ (fun _=>rfl) (fun _=>rfl) (readWire_eval cx cy x v l bound) i.2 i.1

theorem lookupCircuit_eval (cx : Address X a) (cy : Y→BitVec b)
    (x : X) (v : Option Y) (l : List (Row X Y)) (bound : l.length≤q) :
    (lookupCircuit q a b).eval (source cx cy x v l) = value cy (lookup x l) := by
  funext k
  exact lookup_loop _ _ _ _ _ _ _ (fun _=>rfl) (readWire_eval cx cy x v l bound) k q bound

private theorem zero_new (xx : Fin a→Expr I) (vv : Val b→Expr I) (k : Slot a b)
    (hx : ∀i,(xx i).size=0) (hv : ∀i,(vv i).size=0) : (newRow xx vv k).size=0 := by
  rcases k with _|(k|k)
  · rfl
  · exact hx k
  · exact hv k

private theorem storeBit_size (xx : Fin a→Expr I) (vv : Val b→Expr I) (k : Slot a b)
    (hx : ∀i,(xx i).size=0) (hv : ∀i,(vv i).size=0) (i : ℕ) (r : Reader I a b)
    (hr : ∀i k,(r i k).size=0) :
    (storeBit xx vv k i r).size≤(i+1)*(2*a+10) := by
  induction i generalizing r with
  | zero =>
    have e₁ := lt_size xx (addressBits r) hx (fun _ => hr 0 _)
    have e₂ := lt_size (addressBits r) xx (fun _ => hr 0 _) hx
    simp only [storeBit,mux,Expr.size,hr,hv,zero_new xx vv k hx hv]; omega
  | succ i ih =>
    have e₁ := lt_size xx (addressBits r) hx (fun _ => hr 0 _)
    have e₂ := lt_size (addressBits r) xx (fun _ => hr 0 _) hx
    have tail := ih (next r) (fun i k => hr (i+1) k)
    simp only [storeBit,mux,Expr.size,hr,hv,Nat.succ_mul] at *; omega

private theorem lookupBit_size (xx : Fin a→Expr I) (k : Val b) (hx : ∀i,(xx i).size=0)
    (n : ℕ) (r : Reader I a b) (hr : ∀i k,(r i k).size=0) :
    (lookupBit xx k n r).size≤n*(2*a+4) := by
  induction n generalizing r with
  | zero => simp [lookupBit,Expr.size]
  | succ i ih =>
    have e₁ := lt_size xx (addressBits r) hx (fun _ => hr 0 _)
    have e₂ := lt_size (addressBits r) xx (fun _ => hr 0 _) hx
    have tail := ih (next r) (fun i k => hr (i+1) k)
    simp only [lookupBit,mux,Expr.size,hr,Nat.succ_mul] at *; omega

private theorem readWire_zero (n a b i : ℕ) (k : Slot a b) : (readWire n a b i k).size=0 := by unfold readWire; split <;> rfl

theorem storeCircuit_size (q m a b : ℕ) :
    (storeCircuit q m a b).size ≤ m*(a+b+2)*(m*(2*a+10)) := by
  apply (Finset.sum_le_sum (g:=fun _ => m*(2*a+10)) (fun p _ => ?_)).trans_eq
  · simp only [Finset.sum_const,Finset.card_univ,nsmul_eq_mul,Fintype.card_prod,Fintype.card_sum,Fintype.card_unit,Fintype.card_fin,Slot,Val,Nat.cast_id]; ring
  · exact (storeBit_size _ _ p.2 (fun _=>rfl) (fun _=>rfl) p.1 _ (readWire_zero q a b)).trans
      (Nat.mul_le_mul_right _ p.1.isLt)

theorem lookupCircuit_size (q a b : ℕ) :
    (lookupCircuit q a b).size ≤ (b+1)*(q*(2*a+4)) := by
  apply (Finset.sum_le_sum (g:=fun _ => q*(2*a+4)) (fun k _ => ?_)).trans_eq
  · simp only [Finset.sum_const,Finset.card_univ,nsmul_eq_mul,Fintype.card_sum,Fintype.card_unit,Fintype.card_fin,Val,Nat.cast_id]; ring
  · exact lookupBit_size _ k (fun _=>rfl) q _ (readWire_zero q a b)

end Frodo.Security.QuantumSparseStorage.SlotGates

import SecurityProofs.PKE.Theorem4BitCircuit

/-! Uniform Boolean circuits for dense modular matrix and vector operations.
Indexing, gathering fixed coordinates, and fan-out are circuit wiring. -/
namespace Frodo.Security.NormalForm.BitCircuit
open Matrix NormalGame
open scoped BigOperators Matrix
set_option linter.unusedSectionVars false
set_option maxHeartbeats 300000

abbrev WireMatrix (r c w : ℕ) := (Fin r × Fin c) × W w
abbrev Ring (w : ℕ) := ZMod (2^w)

def word (x : Ring w) := BitVec.ofNat w x.val
def encode (x : Ring w) := wires (word x)
def matrix (X : Mtx (Ring w) r c) : WireMatrix r c w → Bool :=
  fun ⟨⟨i,j⟩,a⟩ => encode (X i j) a

@[simp] theorem word_nat (x : Ring w) : (word x).toNat=x.val := by
  simp [word,Nat.mod_eq_of_lt (ZMod.val_lt _)]

theorem word_add (x y : Ring w) : word (x+y) = word x+word y := by
  apply BitVec.eq_of_toNat_eq; simp [ZMod.val_add]
theorem word_mul (x y : Ring w) : word (x*y) = word x*word y := by
  apply BitVec.eq_of_toNat_eq; simp [ZMod.val_mul]
theorem word_neg (x : Ring w) : word (-x) = -(word x) := by
  apply BitVec.eq_of_toNat_eq; simp [ZMod.neg_val']
theorem word_sub (x y : Ring w) : word (x-y) = word x-word y := by
  rw [sub_eq_add_neg, word_add, word_neg]
  apply BitVec.eq_of_toFin_eq
  rw [BitVec.toFin_sub, BitVec.toFin_add, BitVec.toFin_neg]
  exact (sub_eq_add_neg _ _).symm

def route [Fintype O] (f : O → I) : Net I O := .layer (fun j => .var (f j))
def fixed [Fintype O] (c : O → Bool) : Net I O := .layer (fun j => .bit (c j))
theorem route_eval [Fintype O] (f : O → I) (x : I → Bool) : (route f).eval x=x ∘ f := rfl
@[simp] theorem route_size [Fintype O] (f : O → I) : (route f).size=0 := by simp [route,Net.size,Expr.size]
@[simp] theorem fixed_size [Fintype O] (c : O → Bool) : (fixed (I:=I) c).size=0 := by simp [fixed,Net.size,Expr.size]

/-- Reuse both operands to the dot product through fixed wires. -/
def dotNet (w : ℕ) : (k : ℕ) → (Fin k → Two w → I) → Net I (W w)
  | 0,_ => fixed (encode (0 : Ring w))
  | k+1,f => .seq (.fork (dotNet w k (fun j => f j.castSucc))
      (.seq (route (f (Fin.last k))) (mul w))) (add w)

theorem dot_eval (w k : ℕ) (s : I → Bool) (f : Fin k → Two w → I) (a b : Fin k → Ring w)
    (h : ∀ i, s ∘ f i = pair (word (a i)) (word (b i))) :
    (dotNet w k f).eval s=encode (∑ i, a i*b i) := by
  induction k with
  | zero => simp [dotNet,fixed,Net.eval,Expr.eval]
  | succ k ih =>
    rw [Fin.sum_univ_castSucc]
    simp only [dotNet,Net.eval,route_eval,h,mul_eval]
    have ie := ih (fun i => f i.castSucc) (fun i => a i.castSucc) (fun i => b i.castSucc) (fun i => h _)
    rw [ie]
    unfold encode
    rw [word_add,word_mul]
    exact add_eval _ _

def termSize (w : ℕ) := (w+1)*(w+w*w)+w*w

theorem dot_size (w k : ℕ) (f : Fin k → Two w → I) : (dotNet w k f).size ≤ k*termSize w := by
  induction k with
  | zero => simp [dotNet]
  | succ k ih =>
    simp only [dotNet,Net.size,route_size,zero_add]
    have bound := Nat.add_le_add (Nat.add_le_add (ih (fun i => f i.castSucc)) (mul_size w)) (add_size w)
    exact bound.trans_eq (by unfold termSize; ring)

def elemWire (i : Fin r) (j : Fin c) : W w → WireMatrix r c w := fun b => ((i,j),b)

def product (r k c w : ℕ) : Net (WireMatrix r k w ⊕ WireMatrix k c w) (WireMatrix r c w) :=
  .bundle fun ij => dotNet w k (fun s => Sum.elim (fun b => .inl (elemWire ij.1 s b))
    (fun b => .inr (elemWire s ij.2 b)))

theorem product_eval (A : Mtx (Ring w) r k) (B : Mtx (Ring w) k c) :
    (product r k c w).eval (Sum.elim (matrix A) (matrix B))=matrix (A*B) := by
  funext x
  rcases x with ⟨⟨i,j⟩,b⟩
  apply congrFun (dot_eval w k _ _ (A i) (fun s => B s j) ?_)
  intro s; funext bit; cases bit <;> rfl

theorem product_size (r k c w : ℕ) : (product r k c w).size ≤ r*c*k*termSize w := by
  unfold product Net.size
  exact (Finset.sum_le_sum fun ij _ => dot_size w k _).trans_eq (by simp [Nat.mul_assoc])

def mapWord (r c w : ℕ) (f : Net (W w) (W w)) : Net (WireMatrix r c w) (WireMatrix r c w) :=
  .bundle fun ij => .seq (route (elemWire ij.1 ij.2)) f

theorem mapWord_eval (A : Mtx (Ring w) r c) (f : Net (W w) (W w)) (g : Ring w → Ring w)
    (he : ∀a, f.eval (encode a)=encode (g a)) :
    (mapWord r c w f).eval (matrix A)=matrix (A.map g) := by
  funext ⟨⟨i,j⟩,b⟩; exact congrFun (he (A i j)) b

theorem mapWord_size (r c w : ℕ) (f : Net (W w) (W w)) :
    (mapWord r c w f).size=r*c*f.size := by simp [mapWord,Net.size]

def zipWord (r c w : ℕ) (f : Net (Two w) (W w)) :
    Net (WireMatrix r c w ⊕ WireMatrix r c w) (WireMatrix r c w) :=
  .bundle fun ij => .seq (route (Sum.map (elemWire ij.1 ij.2) (elemWire ij.1 ij.2))) f

theorem zipWord_eval (A B : Mtx (Ring w) r c) (f : Net (Two w) (W w)) (g : Ring w → Ring w → Ring w)
    (he : ∀a b, f.eval (Sum.elim (encode a) (encode b))=encode (g a b)) :
    (zipWord r c w f).eval (Sum.elim (matrix A) (matrix B)) = matrix (Matrix.of fun i j => g (A i j) (B i j)) := by
  funext ⟨⟨i,j⟩,bit⟩
  change f.eval _ bit=_
  have e : (route (Sum.map (elemWire i j) (elemWire i j))).eval (Sum.elim (matrix A) (matrix B)) =
      Sum.elim (encode (A i j)) (encode (B i j)) := by funext b; cases b <;> rfl
  rw [e]; exact congrFun (he _ _) _

theorem zipWord_size (r c w : ℕ) (f : Net (Two w) (W w)) :
    (zipWord r c w f).size=r*c*f.size := by simp [zipWord,Net.size]

end Frodo.Security.NormalForm.BitCircuit

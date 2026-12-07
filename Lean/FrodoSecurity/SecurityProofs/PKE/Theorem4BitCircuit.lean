import SecurityProofs.PKE.Theorem4ReductionWork
import Init.Data.BitVec.Bitblast

/-! Boolean circuits for the scalar operations of the power-of-two LWE
reduction. A layer is a finite family of formulas in gates of fan-in at
most three. Sequential composition permits free fan-out of computed wires. -/
namespace Frodo.Security.NormalForm.BitCircuit
open scoped BigOperators
set_option linter.unusedSectionVars false

inductive Expr (I : Type) where
  | var (i : I)
  | bit (b : Bool)
  | lut (f : Bool → Bool → Bool → Bool) (a b c : Expr I)

def Expr.eval (x : I → Bool) : Expr I → Bool
  | .var i => x i
  | .bit b => b
  | .lut f a b c => f (a.eval x) (b.eval x) (c.eval x)

def Expr.size : Expr I → ℕ
  | .var _ | .bit _ => 0
  | .lut _ a b c => a.size+b.size+c.size+1

inductive Net : Type → Type → Type 1 where
  | layer {I O : Type} [Fintype O] (outputs : O → Expr I) : Net I O
  | seq {I J O : Type} (left : Net I J) (right : Net J O) : Net I O
  | fork {I J K : Type} (left : Net I J) (right : Net I K) : Net I (J ⊕ K)

  | bundle {I J O : Type} [Fintype J] (f : J → Net I O) : Net I (J × O)

def Net.eval : Net I O → (I → Bool) → (O → Bool)
  | @Net.layer _ _ _ o, x => fun i => (o i).eval x
  | @Net.bundle _ _ _ _ f, x => fun j => (f j.1).eval x j.2
  | .seq a b, x => b.eval (a.eval x)
  | .fork a b, x => Sum.elim (a.eval x) (b.eval x)

def Net.size : Net I O → ℕ
  | @Net.bundle _ _ _ _ f => ∑ j, (f j).size
  | @Net.layer _ _ _ o => ∑ i, (o i).size
  | .seq a b | .fork a b => a.size+b.size

abbrev W (w : ℕ) := Fin w
abbrev Two (w : ℕ) := Fin w ⊕ Fin w

def wires {w : ℕ} (x : BitVec w) : Fin w → Bool := fun i => x.getLsbD i

def pair {w : ℕ} (x y : BitVec w) : Two w → Bool := Sum.elim (wires x) (wires y)

private def readBit (side : Fin w → I) (k : ℕ) : Expr I :=
  if h : k<w then .var (side ⟨k,h⟩) else .bit false

private def carry (w : ℕ) : ℕ → Expr (Two w)
  | 0 => .bit false
  | k+1 => .lut Bool.atLeastTwo (readBit Sum.inl k) (readBit Sum.inr k) (carry w k)

private theorem carry_eval (x y : BitVec w) (k : ℕ) (h : k≤w) :
    (carry w k).eval (pair x y) = BitVec.carry k x y false := by
  induction k with
  | zero => simp [carry,Expr.eval]
  | succ k ih =>
    have hk : k<w := by omega
    rw [BitVec.carry_succ]
    simp only [carry,Expr.eval,ih (by omega),readBit,dif_pos hk]; rfl

private theorem size_readBit (side : Fin w → I) (k : ℕ) : (readBit side k).size=0 := by
  unfold readBit; split <;> rfl

private theorem size_carry (w k : ℕ) : (carry w k).size=k := by
  induction k with
  | zero => rfl
  | succ k ih => simp [carry,Expr.size,size_readBit,ih]

def add (w : ℕ) : Net (Two w) (W w) :=
  .layer fun i => .lut (fun x y c => x ^^ (y ^^ c)) (.var (.inl i)) (.var (.inr i)) (carry w i)

theorem add_eval (x y : BitVec w) : (add w).eval (pair x y) = wires (x+y) := by
  funext i
  exact (congrArg (fun c => x.getLsbD i ^^ (y.getLsbD i ^^ c)) (carry_eval x y i i.isLt.le)).trans
    (BitVec.getLsbD_add i.isLt x y).symm

theorem add_size (w : ℕ) : (add w).size ≤ w*w := by
  unfold add Net.size
  apply (Finset.sum_le_sum (g:=fun _ => w) (fun i _ => ?_)).trans_eq
  · simp
  · simp only [Expr.size,size_carry,zero_add]; exact i.isLt

/-- The bit at position i in the j-th shifted partial product. The public
shift distance determines a wire at circuit construction time. -/
def partialProduct (w j : ℕ) : Net (Two w) (W w) :=
  .layer fun i => if j ≤ i.val then
    .lut (fun a b _ => a && b) (readBit Sum.inr j) (readBit Sum.inl (i.val-j)) (.bit false)
    else .bit false

private theorem partial_eval (x y : BitVec w) (j : ℕ) :
    (partialProduct w j).eval (pair x y) = wires (if y.getLsbD j then x <<< j else 0) := by
  funext i
  have hj : (readBit Sum.inr j).eval (pair x y) = y.getLsbD j := by
    by_cases h : j<w
    · simp [readBit,h,Expr.eval,pair,wires]
    · simp [readBit,h,Expr.eval,BitVec.getLsbD_of_ge _ _ (by omega : w≤j)]
  by_cases e : j ≤ i.val
  · have h : i.val-j<w := (Nat.sub_le ..).trans_lt i.isLt
    have jlt := e.trans_lt i.isLt
    simp only [partialProduct,Net.eval,if_pos e,Expr.eval,hj,readBit,dif_pos h]
    cases b : y.getLsbD j <;> simp only [BitVec.getLsbD_eq_getElem jlt] at b <;> simp [pair,wires,BitVec.getLsbD_shiftLeft,i.isLt,not_lt.mpr e,jlt,Expr.eval,b,h]
  · cases b : y.getLsbD j <;> simp [partialProduct,Net.eval,e,Expr.eval,wires,BitVec.getLsbD_shiftLeft]

private theorem partial_size (w j : ℕ) : (partialProduct w j).size ≤ w := by
  unfold partialProduct Net.size
  apply (Finset.sum_le_sum (g:=fun _ => 1) (fun i _ => ?_)).trans_eq
  · simp
  · dsimp only; split <;> simp [Expr.size,size_readBit]

def mulSteps (w : ℕ) : ℕ → Net (Two w) (W w)
  | 0 => partialProduct w 0
  | j+1 => .seq (.fork (mulSteps w j) (partialProduct w (j+1))) (add w)

theorem mulSteps_eval (x y : BitVec w) (j : ℕ) : (mulSteps w j).eval (pair x y) = wires (BitVec.mulRec x y j) := by
  induction j with
  | zero => simpa [mulSteps,BitVec.mulRec_zero_eq] using partial_eval x y 0
  | succ j ih =>
    simp only [mulSteps,Net.eval,ih,partial_eval,BitVec.mulRec_succ_eq]
    exact add_eval _ _

private theorem mulSteps_size (w j : ℕ) : (mulSteps w j).size ≤ (j+1)*(w+w*w) := by
  induction j with
  | zero => exact (partial_size w 0).trans (by simp)
  | succ j ih =>
    simp only [mulSteps,Net.size]
    have := Nat.add_le_add (Nat.add_le_add ih (partial_size w (j+1))) (add_size w)
    exact this.trans_eq (by ring)

def mul (w : ℕ) := mulSteps w w
theorem mul_eval (x y : BitVec w) : (mul w).eval (pair x y) = wires (x*y) := by
  rw [BitVec.mul_eq_mulRec]; exact mulSteps_eval .. 
theorem mul_size (w : ℕ) : (mul w).size ≤ (w+1)*(w+w*w) := mulSteps_size w w

def neg (w : ℕ) : Net (W w) (W w) :=
  .seq (.fork (.layer (fun i => .lut (fun a _ _ => !a) (.var i) (.bit false) (.bit false)))
    (.layer (fun i => .bit (wires (1 : BitVec w) i)))) (add w)

theorem neg_eval (x : BitVec w) : (neg w).eval (wires x) = wires (-x) := by
  rw [BitVec.neg_eq_not_add]
  apply Eq.trans _ (add_eval (~~~x) 1)
  unfold neg Net.eval; apply congrArg (add w).eval
  funext i; cases i <;> simp [Net.eval,Expr.eval,pair,wires,BitVec.getLsbD_not]

theorem neg_size (w : ℕ) : (neg w).size ≤ w+w*w := by
  simpa [neg,Net.size,Expr.size] using Nat.add_le_add_left (add_size w) w

def sub (w : ℕ) : Net (Two w) (W w) :=
  .seq (.fork (.layer fun i => .var (.inl i))
    (.seq (.layer fun i => .var (.inr i)) (neg w))) (add w)

theorem sub_eval (x y : BitVec w) : (sub w).eval (pair x y) = wires (x-y) := by
  have hsub : x - y = x + (-y) := by
    apply BitVec.eq_of_toFin_eq
    rw [BitVec.toFin_sub, BitVec.toFin_add, BitVec.toFin_neg]
    exact sub_eq_add_neg x.toFin y.toFin
  rw [hsub]
  change (add w).eval (Sum.elim (wires x) ((neg w).eval (wires y))) = _
  rw [neg_eval]; exact add_eval ..

theorem sub_size (w : ℕ) : (sub w).size ≤ (w+w*w)+w*w := by
  simpa [sub,Net.size,Expr.size] using Nat.add_le_add (neg_size w) (add_size w)

end Frodo.Security.NormalForm.BitCircuit

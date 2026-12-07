import SecurityProofs.PKE.Theorem4BitMatrix
import SecurityProofs.PKE.Theorem4BitSquare
import Mathlib.Data.List.ProdSigma

/-! Public square-and-multiply circuit and the bitwise inverse certificate. -/
namespace Frodo.Security.NormalForm.BitCircuit
open Matrix NormalGame
open scoped Matrix BigOperators
set_option maxHeartbeats 350000
set_option linter.unusedSectionVars false

def power (n w : ℕ) : ℕ → ℕ → Net (WireMatrix n n w) (WireMatrix n n w)
  | 0,_ => fixed (matrix (1 : Mtx (Ring w) n n))
  | t+1,e =>
    let old := power n w t (e/2)
    let both := Net.fork (route id) (route id)
    let sq := Net.seq old (.seq both (product n n n w))
    if e%2=1 then .seq (.fork sq (route id)) (product n n n w) else sq

private theorem square_eval (A : Mtx (Ring w) n n) :
    ((Net.fork (route id) (route id)).seq (product n n n w)).eval (matrix A)=matrix (A^2) := by
  rw [pow_two]; exact product_eval .. 

theorem power_eval (n w : ℕ) (A : Mtx (Ring w) n n) (t e : ℕ) (cap : e<2^t) :
    (power n w t e).eval (matrix A)=matrix (A^e) := by
  induction t generalizing e with
  | zero => have z : e=0 := by simpa using cap
            subst e; simp [power,fixed,Net.eval,Expr.eval]
  | succ t ih =>
    have h : e/2<2^t := by rw [pow_succ] at cap; omega
    unfold power
    split
    · rename_i odd
      change (product n n n w).eval (Sum.elim (((Net.fork (route id) (route id)).seq _).eval
        ((power n w t (e/2)).eval (matrix A))) (matrix A))=_
      rw [ih _ h,square_eval,product_eval,←pow_mul,←pow_succ]
      exact congrArg (fun k : ℕ => matrix (A^k)) (by omega)
    · rename_i even
      change ((Net.fork (route id) (route id)).seq _).eval ((power n w t (e/2)).eval (matrix A))=_
      rw [ih _ h,square_eval,←pow_mul]
      exact congrArg (fun k : ℕ => matrix (A^k)) (by omega)

theorem power_size (n w t e : ℕ) :
    (power n w t e).size ≤ t*(2*(n*n*n*termSize w)) := by
  induction t generalizing e with
  | zero => simp [power]
  | succ t ih =>
    unfold power; split <;> simp only [Net.size,route_size,zero_add,add_zero]
    all_goals have k := ih (e/2)
    all_goals have p := product_size n n n w
    all_goals rw [Nat.succ_mul]; omega

def inverseNet (n d : ℕ) := power n (d+1) (n*n+d) (BitSquare.exponent d n-1)

theorem inverse_eval (d n : ℕ) (A : Mtx (RingQ d) n n) :
    (inverseNet n d).eval (matrix A)=matrix (BitSquare.inverse d n A) := by
  apply power_eval
  have p := BitSquare.exponent_pos d n
  have b := BitSquare.exponent_le d n
  omega

def eqBits (target : J→Bool) : List J → Expr J
  | [] => .bit true
  | j::l => .lut (fun a b p => (a==b) && p) (.var j) (.bit (target j)) (eqBits target l)

theorem eqBits_spec (target x : J→Bool) (l : List J) :
    (eqBits target l).eval x = true ↔ ∀ j ∈ l, x j=target j := by
  induction l with
  | nil => simp [eqBits,Expr.eval]
  | cons j l ih => simp [eqBits,Expr.eval,ih]

theorem eqBits_size (target : J→Bool) (l : List J) : (eqBits target l).size=l.length := by
  induction l with
  | nil => rfl
  | cons j l ih => simp [eqBits,Expr.size,ih]

def identityCheck (n w : ℕ) : Net (WireMatrix n n w) Unit :=
  .layer fun _ => eqBits (matrix (1 : Mtx (Ring w) n n))
    ((List.finRange n ×ˢ List.finRange n) ×ˢ List.finRange w)

theorem matrix_injective : Function.Injective (@matrix w r c) := by
  intro A B h
  ext i j
  have hw : word (A i j)=word (B i j) := BitVec.eq_of_getLsbD_eq fun k hk => congrFun h ((i,j),⟨k,hk⟩)
  exact ZMod.val_injective _ (by simpa using congrArg BitVec.toNat hw)

theorem check_eval (A : Mtx (Ring w) n n) :
    (identityCheck n w).eval (matrix A) () = true ↔ A=1 := by
  change (eqBits _ _).eval _=true ↔ _
  rw [eqBits_spec]
  constructor
  · intro h
    apply matrix_injective
    funext ⟨⟨i,j⟩,k⟩; exact h _ (by simp)
  · rintro rfl _ _; rfl

theorem check_size (n w : ℕ) : (identityCheck n w).size=n*n*w := by
  simp [identityCheck,Net.size,eqBits_size,List.length_product]

def decodeWord (v : Fin w → Bool) : BitVec w :=
  (BitVec.ofBoolListLE (List.ofFn v)).cast (by simp)

theorem decode_word (a : BitVec w) : decodeWord (wires a)=a := by
  apply BitVec.eq_of_getLsbD_eq; intro i hi
  simp [decodeWord, BitVec.getLsbD_ofBoolListLE, List.getD_eq_getElem?_getD,
    List.getElem?_eq_getElem (by simpa using hi : i<(List.ofFn (wires a)).length), wires]

def decode (v : Fin w → Bool) : Ring w := ((decodeWord v).toNat:Ring w)

theorem decode_encode (a : Ring w) : decode (encode a) = a := by
  simp [decode,encode,decode_word]

end Frodo.Security.NormalForm.BitCircuit

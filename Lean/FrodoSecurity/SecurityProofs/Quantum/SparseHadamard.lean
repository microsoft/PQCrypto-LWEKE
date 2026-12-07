import SecurityProofs.Quantum.ExtractCell
import SecurityProofs.Quantum.Figure5.QuantumXOF

/-! Synthesis of the sparse random-oracle cell unitary on bit strings.
One product Hadamard on each side of a transposition exchanges the empty
symbol and the uniform superposition, while fixing their common complement. -/
namespace Frodo.Security.QuantumSparseHadamard
open Frodo Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumExtract
open scoped Classical BigOperators ComplexConjugate
noncomputable section

def Word : ℕ → Type
  | 0 => Unit
  | n+1 => Bool × Word n

instance wordFin : (n : ℕ) → Fintype (Word n)
  | 0 => inferInstanceAs (Fintype Unit)
  | n+1 => @instFintypeProd Bool (Word n) _ (wordFin n)

def zero : (n : ℕ) → Word n
  | 0 => ()
  | n+1 => (false,zero n)

instance (n : ℕ) : Nonempty (Word n) := ⟨zero n⟩

theorem card (n : ℕ) : Fintype.card (Word n) = 2^n := by
  induction n with
  | zero => rfl
  | succ n ih =>
    change Fintype.card (Bool × Word n)=_
    simp [Fintype.card_prod,ih,pow_succ,mul_comm]

def c : ℂ := ((Real.sqrt 2)⁻¹:ℝ)

def w (n : ℕ) : ℂ := c^n

private theorem c_sq : c*c=1/2 := by
  have h : Real.sqrt 2 * Real.sqrt 2 = 2 := Real.mul_self_sqrt (by norm_num)
  have t : ((Real.sqrt 2:ℝ):ℂ)*((Real.sqrt 2:ℝ):ℂ)=2 := by exact_mod_cast h
  simp only [c,Complex.ofReal_inv,←mul_inv,t,one_div]

theorem coeff (n : ℕ) : w n=(((Real.sqrt (Fintype.card (Word n):ℝ))⁻¹:ℝ):ℂ) := by
  have power : Real.sqrt ((2:ℝ)^n)=(Real.sqrt 2)^n := by
    induction n with
    | zero => simp
    | succ n ih => rw [pow_succ,pow_succ,Real.sqrt_mul (by positivity : 0≤(2:ℝ)^n),ih]
  rw [card,Nat.cast_pow,Nat.cast_ofNat,power,←inv_pow,Complex.ofReal_pow];rfl

/-- Tensor product of n actual two-input Hadamards. At step n+1 a single
one-qubit gate acts on the first wire in parallel across all remaining basis states. -/
def walsh : (n : ℕ) → (Word n→ℂ) → Word n → ℂ
  | 0,x,i => x i
  | n+1,x,(b,i) => c*(walsh n (fun j => x (false,j)) i+
      (if b then -walsh n (fun j => x (true,j)) i else walsh n (fun j => x (true,j)) i))

theorem walsh_linear (n) (x y : Word n→ℂ) (a b : ℂ) (i) :
    walsh n (fun j => a*x j+b*y j) i = a*walsh n x i+b*walsh n y i := by
  induction n with
  | zero => rfl
  | succ n ih => rcases i with ⟨bit,i⟩;cases bit <;> simp only [walsh,if_true,if_false,Bool.false_eq_true] <;> rw [ih,ih] <;> ring

theorem walsh_twice (n) (x : Word n→ℂ) (i) : walsh n (walsh n x) i=x i := by
  induction n with
  | zero => rfl
  | succ n ih =>
    rcases i with ⟨bit,i⟩
    have pos : (fun j => walsh (n+1) x (false,j)) =
        (fun j => c*walsh n (fun z => x (false,z)) j+c*walsh n (fun z => x (true,z)) j) := by funext j;simp [walsh,mul_add]
    have neg : (fun j => walsh (n+1) x (true,j)) =
        (fun j => c*walsh n (fun z => x (false,z)) j+(-c)*walsh n (fun z => x (true,z)) j) := by funext j;simp [walsh,mul_add]
    change c*(walsh n (fun j => walsh (n+1) x (false,j)) i+
      (if bit then -walsh n (fun j => walsh (n+1) x (true,j)) i else walsh n (fun j => walsh (n+1) x (true,j)) i))=x (bit,i)
    rw [pos,neg,walsh_linear,walsh_linear]
    simp only [ih]
    cases bit
    · simp only [Bool.false_eq_true,if_false];linear_combination (2*x (false,i))*c_sq
    · simp only [if_true];linear_combination (2*x (true,i))*c_sq

theorem walsh_zero (n) (x : Word n→ℂ) : walsh n x (zero n) = w n * ∑ i,x i := by
  induction n with
  | zero =>
    change x () = (1:ℂ) * ∑ i : Unit, x i
    rw [one_mul]
    exact (Fintype.sum_unique (fun i : Unit => x i)).symm
  | succ n ih =>
    have total : (∑ j : Word (n+1), x j) = ∑ b : Bool, ∑ j : Word n, x (b,j) :=
      Fintype.sum_prod_type (fun j : Bool × Word n => x j)
    rw [total]
    simp only [zero,walsh,ih,Fintype.sum_bool,w,pow_succ,Bool.false_eq_true,if_false]
    ring

theorem walsh_delta (n) (i : Word n) : walsh n (fun j => if j=zero n then (1:ℂ) else 0) i=w n := by
  classical
  induction n with
  | zero =>
    cases i
    simp only [walsh, zero, w, pow_zero]
    exact if_pos rfl
  | succ n ih =>
    rcases i with ⟨b,i⟩
    have off : walsh n (fun _ => 0) i=0 := by
      simpa using walsh_linear n (fun _=>0) (fun _=>0) 0 0 i
    let δ := fun j : Word (n+1) => if j=zero (n+1) then (1:ℂ) else 0
    have low : (fun j => δ (false,j)) = (fun j : Word n => if j=zero n then (1:ℂ) else 0) := by
      funext j
      by_cases e : j=zero n
      · subst j
        exact (show δ (false,zero n) = 1 from if_pos rfl).trans (if_pos rfl).symm
      · exact (if_neg (fun q => e (congrArg Prod.snd q))).trans (if_neg e).symm
    have high : (fun j : Word n => δ (true,j))=fun _ => (0:ℂ) := by
      funext j;exact if_neg (fun q => Bool.noConfusion (congrArg Prod.fst q))
    change c*(walsh n (fun j => δ (false,j)) i+(if b then -walsh n (fun j => δ (true,j)) i else walsh n (fun j => δ (true,j)) i))=_
    rw [low,high,off,ih];cases b <;> simp [w,pow_succ,mul_comm]

/-- Apply n controlled Hadamards to occupied cells only, then swap the
empty marker and the occupied all-zero word, then reverse the first layer. -/
def layer (n) (x : Option (Word n) → ℂ) : Option (Word n) → ℂ
  | none => x none
  | some i => walsh n (fun j => x (some j)) i

def cellCircuit (n) (x : Option (Word n) → ℂ) : Option (Word n) → ℂ :=
  layer n ((layer n x) ∘ Equiv.swap none (some (zero n)))

theorem circuit_blank (n : ℕ) (x : Option (Word n)→ℂ) :
    cellCircuit n x none=w n*∑ j,x (some j) := by
  simp only [cellCircuit,layer,Function.comp_apply,Equiv.swap_apply_left,walsh_zero]

theorem circuit_present (n : ℕ) (x : Option (Word n)→ℂ) (j : Word n) :
    cellCircuit n x (some j) = x (some j)+w n*(x none-w n*∑ i,x (some i)) := by
  let f := fun i => x (some i)
  let z := walsh n f (zero n)
  have col : (fun i : Word n => (layer n x ∘ Equiv.swap none (some (zero n))) (some i))=
      (fun i => 1*walsh n f i+(x none-z)*(if i=zero n then 1 else 0)) := by
    funext i;by_cases hit : i=zero n
    · subst i;simp [z,f,layer]
    · have ne : some i ≠ some (zero n) := mt Option.some.inj hit
      simp [Equiv.swap_apply_of_ne_of_ne (by simp : some i≠none) ne,hit,layer,f]
  change walsh n _ j=_
  rw [col,walsh_linear,walsh_twice,walsh_delta]
  simp only [z,f,walsh_zero,one_mul];ring

private theorem axis_inner (n : ℕ) (x : Cell (Word n)) :
    inner (𝕜:=ℂ) (axis (Word n)) x=x none-w n*∑ j,x (some j) := by
  rw [PiLp.inner_apply,Fintype.sum_option]
  have stored (j : Word n) : (axis (Word n)) (some j)= -w n := by simp [axis,empty,flat,coeff]
  have blank : axis (Word n) none=1 := by simp [axis,empty,flat]
  simp only [stored,blank,RCLike.inner_apply,map_one,mul_one,map_neg,coeff,
    Complex.conj_ofReal,mul_neg,Finset.sum_neg_distrib,←Finset.sum_mul]
  ring

/-- Equality with the exact compressed-oracle unitary on every amplitude,
including superpositions entangled with arbitrary external work registers. -/
theorem circuit_exact (n : ℕ) (x : Cell (Word n)) (i : Option (Word n)) :
    cellCircuit n (fun j => x j) i=decompress (Word n) x i := by
  rw [decompress_apply,axis_inner]
  cases i with
  | none =>
    rw [circuit_blank]
    change _=x none-(x none-w n*∑ j,x (some j))*(axis (Word n) none)
    simp [axis,empty,flat]
  | some j =>
    rw [circuit_present]
    change _=x (some j)-(x none-w n*∑ j,x (some j))*(axis (Word n) (some j))
    have a : axis (Word n) (some j)= -w n := by simp [axis,empty,flat,coeff]
    rw [a];ring

end
end Frodo.Security.QuantumSparseHadamard

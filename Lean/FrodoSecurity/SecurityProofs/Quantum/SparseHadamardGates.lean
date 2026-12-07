import SecurityProofs.Quantum.SparseHadamard

/-! A counted circuit for the controlled-Hadamard layers and the single
blank-to-zero transposition. Negative controls are expanded into X gates,
a Toffoli and reversed X gates. The workspace is returned clean. -/
namespace Frodo.Security.QuantumSparseHadamard
open Frodo QuantumPuncture QuantumExtract
open scoped Classical
noncomputable section

/-- A tensor-product circuit with one single-wire Hadamard per node. -/
inductive TensorCircuit : ℕ → Type where
  | start : TensorCircuit 0
  | hadamard {n} (tail : TensorCircuit n) : TensorCircuit (n+1)

def TensorCircuit.eval : {n : ℕ} → TensorCircuit n → (Word n→ℂ) → Word n→ℂ
  | _,.start,x,i => x i
  | _,.hadamard h,x,(b,i) => c*(h.eval (fun j => x (false,j)) i+
      (if b then -h.eval (fun j => x (true,j)) i else h.eval (fun j => x (true,j)) i))

def TensorCircuit.size : {n : ℕ} → TensorCircuit n → ℕ
  | _,.start => 0
  | _,.hadamard tail => tail.size+1

def tensor : (n : ℕ) → TensorCircuit n
  | 0 => .start
  | n+1 => .hadamard (tensor n)

theorem tensor_size (n) : (tensor n).size=n := by induction n <;> simp [tensor,TensorCircuit.size, *]

theorem tensor_eval (n) (x : Word n→ℂ) (j : Word n) : (tensor n).eval x j=walsh n x j := by
  induction n with
  | zero => rfl
  | succ n ih => rcases j with ⟨b,j⟩;simp [tensor,TensorCircuit.eval,walsh,ih]

def enabledLayer (C : TensorCircuit n) (x : Option (Word n) → ℂ) : Option (Word n)→ℂ
  | none => x none
  | some j => C.eval (fun t => x (some t)) j

/-- Count the negatively controlled Toffoli and its inverse at each bit.
A negative control uses X on the control before and after a positive one. -/
def ladder : (n : ℕ) → Word n → Bool → Bool → Word n → (Bool × Word n) × ℕ
  | 0,_,en,t,_ => ((t ^^ en,()),1)
  | n+1,(b,x),en,t,(a,s) =>
    let mask := en && !b
    let a' := a ^^ mask
    let k := ladder n x a' t s
    ((k.1.1,(a' ^^ mask,k.1.2)),3+k.2+3)

theorem ladder_clean (n) (x : Word n) (en t : Bool) :
    ladder n x en t (zero n)=((t ^^ (en && decide (x=zero n)),zero n),6*n+1) := by
  induction n generalizing en t with
  | zero =>
    have h : x = zero 0 := Subsingleton.elim (α := Unit) _ _
    have test : decide (x = zero 0) = true := decide_eq_true h
    erw [test]
    cases en <;> cases t <;> simp [ladder, zero]
  | succ n ih =>
    rcases x with ⟨b,x⟩
    have eq : (b,x)=(zero (n+1)) ↔ b=false ∧ x=zero n :=
      ⟨fun h => ⟨congrArg Prod.fst h,congrArg Prod.snd h⟩,by rintro ⟨rfl,rfl⟩;rfl⟩
    have test : @decide ((b,x)=zero (n+1)) (Classical.propDecidable _) = ((!b) && decide (x=zero n)) := by
      apply Bool.eq_iff_iff.mpr
      simp [eq]
    erw [test]
    simp only [ladder,zero,ih]
    have num : 3+(6*n+1)+3=6*(n+1)+1 := by omega
    rw [num]
    generalize decide (x=zero n)=d
    cases b <;> cases en <;> cases t <;> cases d <;> rfl

def encode (n : ℕ) : Option (Word n) → Bool × Word n
  | none => (false,zero n)
  | some j => (true,j)

theorem ladder_swap (n) (j : Option (Word n)) :
    let v := encode n j
    ((ladder n v.2 true v.1 (zero n)).1.1,v.2)=encode n (Equiv.swap none (some (zero n)) j) := by
  cases j with
  | none => simp [encode,ladder_clean]
  | some j =>
    by_cases e : j=zero n
    · subst j;simp [encode,ladder_clean]
    · simp [Equiv.swap_apply_of_ne_of_ne (by simp : some j≠none) (mt Option.some.inj e),encode,ladder_clean,e]

/-- Two controlled Hadamard layers and the reversible clean-workspace ladder.
A one- or two-qubit controlled Hadamard, X, CNOT, or Toffoli counts once. -/
theorem gate_synthesis (n : ℕ) (x : Cell (Word n)) (j : Option (Word n)) :
    let T := tensor n
    let lookup := enabledLayer T (fun i => x i)
    enabledLayer T (lookup ∘ Equiv.swap none (some (zero n))) j=decompress (Word n) x j ∧
      T.size + (ladder n (encode n j).2 true (encode n j).1 (zero n)).2 + T.size=8*n+1 := by
  intro T lookup
  have e (v : Option (Word n) → ℂ) : enabledLayer T v=layer n v := by
    funext j;cases j with
    | none => rfl
    | some j => exact tensor_eval n _ j
  constructor
  · simpa only [lookup,e] using! circuit_exact n x j
  · simp only [T,tensor_size,ladder_clean];omega

end
end Frodo.Security.QuantumSparseHadamard

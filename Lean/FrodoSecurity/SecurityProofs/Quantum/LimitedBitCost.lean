import SecurityProofs.Quantum.Figure5.LimitedHash

/-! A binary-field multiplication circuit and a sequential Horner evaluation
for the public hash. A multiplication layer reads the previous register
once per wire use, then retains the computed vector for the next layer. -/
namespace Frodo.Security.QuantumLimitedBitCost
open Frodo QuantumLimitedTables
open scoped BigOperators Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 160000
abbrev B := ZMod 2
abbrev Word (m : ℕ) := Fin m → B

inductive Term (m : ℕ) where
  | left (i : Fin m)
  | right (i : Fin m)
  | constant (c : B)
  | xor (a b : Term m)
  | and (a b : Term m)

def Term.eval {m : ℕ} (x y : Word m) : Term m → B
  | .left i => x i
  | .right i => y i
  | .constant c => c
  | .xor a b => a.eval x y + b.eval x y
  | .and a b => a.eval x y * b.eval x y

def Term.size {m : ℕ} : Term m→ℕ
  | .left _ | .right _ | .constant _ => 0
  | .xor a b | .and a b => a.size+b.size+1

private def xorAll {m : ℕ} : (n : ℕ) → (Fin n → Term m) → Term m
  | 0,_ => .constant 0
  | n+1,f => .xor (f 0) (xorAll n (fun i => f i.succ))

private theorem eval_xor {m : ℕ} (n : ℕ) (f : Fin n → Term m) (x y : Word m) :
    (xorAll n f).eval x y=∑ i,(f i).eval x y := by
  induction n with
  | zero => simp [xorAll,Term.eval]
  | succ n ih => rw [Fin.sum_univ_succ];exact congrArg (_+·) (ih _)

private theorem size_xor {m : ℕ} (n : ℕ) (f : Fin n → Term m) :
    (xorAll n f).size=n+∑i,(f i).size := by
  induction n with
  | zero => simp [xorAll,Term.size]
  | succ n ih => rw [Fin.sum_univ_succ,xorAll,Term.size,ih];omega

variable {K : Type} [Field K] [Algebra B K] {m : ℕ}

/-- Structure constants are fixed by the field and basis. Each varying input
bit is read from an operand; every arithmetic node is one XOR or AND. -/
def multiply (basis : Module.Basis (Fin m) B K) (k : Fin m) : Term m :=
  xorAll m fun i => xorAll m fun j =>
    .and (.and (.left i) (.right j)) (.constant (basis.equivFun (basis i*basis j) k))

theorem multiply_correct (basis : Module.Basis (Fin m) B K) (x y : Word m) (k : Fin m) :
    (multiply basis k).eval x y=basis.equivFun (basis.equivFun.symm x*basis.equivFun.symm y) k := by
  simp only [multiply,eval_xor,Term.eval]
  rw [basis.equivFun_symm_apply,basis.equivFun_symm_apply]
  simp only [Finset.sum_mul,Finset.mul_sum,smul_mul_assoc,mul_smul_comm,map_sum,map_smul,
    Finset.sum_apply,Pi.smul_apply,smul_eq_mul,mul_assoc]
  rw [Finset.sum_comm]
  apply Finset.sum_congr rfl;intro i _
  apply Finset.sum_congr rfl;intro j _
  exact mul_left_comm ..

theorem multiply_size (basis : Module.Basis (Fin m) B K) (k : Fin m) :
    (multiply basis k).size=3*m^2+m := by
  simp [multiply,size_xor,Term.size,Finset.sum_add_distrib]
  ring

/-- Evaluate the coefficient vector with one multiply layer and one
coordinatewise XOR per coefficient. The final field word is kept in a register. -/
def horner (basis : Module.Basis (Fin m) B K) (x : Word m) : {n : ℕ} → (Fin n → Word m) → Word m
  | 0,_ => 0
  | n+1,c =>
    let tail := horner basis x (fun i : Fin n => c i.succ)
    fun k => c 0 k+(multiply basis k).eval x tail

theorem horner_correct (basis : Module.Basis (Fin m) B K) (x : K) (n : ℕ) (c : Fin n→K) :
    horner basis (basis.equivFun x) (fun i => basis.equivFun (c i)) =
      basis.equivFun (∑i,c i*x^(i:ℕ)) := by
  induction n with
  | zero => simp [horner]
  | succ n ih =>
    ext k
    rw [Fin.sum_univ_succ]
    simp only [horner,ih,multiply_correct,LinearEquiv.symm_apply_apply,Fin.val_zero,Fin.val_succ,pow_zero,mul_one]
    have eq : x*(∑ i : Fin n,c i.succ*x^(i:ℕ)) = ∑ i : Fin n,c i.succ*x^((i:ℕ)+1) := by
      rw [Finset.mul_sum];apply Finset.sum_congr rfl;intro j _;rw [pow_succ];ring
    simp only [eq,map_add,Pi.add_apply]

def gates (basis : Module.Basis (Fin m) B K) : ℕ → ℕ
  | 0 => 0
  | n+1 => gates basis n + ∑k : Fin m, ((multiply basis k).size+1)

theorem gates_eq (basis : Module.Basis (Fin m) B K) (n : ℕ) : gates basis n=n*(3*m^3+m^2+m) := by
  induction n with
  | zero => simp [gates]
  | succ n ih => simp only [gates,ih,multiply_size,Finset.sum_const,Finset.card_univ,Fintype.card_fin,nsmul_eq_mul,Nat.cast_id];ring

/-- The coordinate circuit, started on the wire serialization, evaluates
the exact hash function sampled by the public-key tester. -/
theorem frodo_eval (p : KEM.Profile) (n : ℕ) (seed : Fin n → Figure5LimitedHash.Elem p)
    (a : Figure5LimitedHash.Domain p) :
    let b := Figure5LimitedEncoding.basis p
    let input : Word (Figure5LimitedEncoding.bits p) := fun i =>
      Figure5LimitedEncoding.bit (Figure5LimitedEncoding.pad (Figure5LimitedEncoding.wireBits p a) i)
    Figure5LimitedEncoding.decode p (b.equivFun.symm (horner b input (fun i => b.equivFun (seed i))))=
      Figure5LimitedHash.eval seed a := by
  intro b input
  have eq : input=b.equivFun (Figure5LimitedHash.code p a) := (b.equivFun.apply_symm_apply input).symm
  rw [eq,horner_correct,LinearEquiv.symm_apply_apply]
  rfl

end
end Frodo.Security.QuantumLimitedBitCost

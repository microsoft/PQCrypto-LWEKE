import Proofs.ResidueLaws

/-! Correctness of the abstract, deterministic-with-coins FrodoKEM operations.
The proof is entirely in the residue ring: it does not use word arithmetic, wire
formats, cryptographic implementations, or either refinement layer. -/
namespace Frodo.Algebraic

private def sum {d n : Nat} (f : Fin n → Residue d) : Residue d :=
  Fin.foldl n (fun acc i => acc + f i) 0

private theorem sum_last {d n : Nat} (f : Fin (n+1) → Residue d) :
    sum f = sum (fun i : Fin n => f i.castSucc) + f (Fin.last n) :=
  Fin.foldl_succ_last _ _

local instance (d : Nat) : Std.Associative (fun (a b : Residue d) => a + b) :=
  ⟨Residue.add_assoc⟩
local instance (d : Nat) : Std.Commutative (fun (a b : Residue d) => a + b) :=
  ⟨Residue.add_comm⟩

private theorem sum_zero {d n : Nat} : sum (fun _ : Fin n => (0 : Residue d)) = 0 := by
  induction n with
  | zero => rfl
  | succ n ih => rw [sum_last, ih, Residue.add_zero]

private theorem sum_add {d n : Nat} (f g : Fin n → Residue d) :
    sum (fun i => f i + g i) = sum f + sum g := by
  induction n with
  | zero => exact (Residue.add_zero _).symm
  | succ n ih =>
    simp only [sum_last, ih]
    ac_rfl

private theorem left_sum {d n : Nat} (x : Residue d) (f : Fin n → Residue d) :
    x * sum f = sum (fun i => x * f i) := by
  induction n with
  | zero =>
    change x * (0 : Residue d) = 0
    apply Fin.ext
    simp [Fin.val_mul]
  | succ n ih => simp only [sum_last, Residue.mul_add, ih]

private theorem right_sum {d n : Nat} (f : Fin n → Residue d) (x : Residue d) :
    sum f * x = sum (fun i => f i * x) := by
  rw [Residue.mul_comm, left_sum]; simp only [Residue.mul_comm x]

private theorem sum_interchange {d m n : Nat} (f : Fin m → Fin n → Residue d) :
    sum (fun i => sum (f i)) = sum (fun j => sum (fun i => f i j)) := by
  induction m with
  | zero => exact sum_zero.symm
  | succ m ih =>
    rw [sum_last]
    simp only [sum_last (n := m), sum_add]
    rw [ih (fun i j => f i.castSucc j)]

private theorem mul_apply (a : Mat d r n) (b : Mat d n c) (i : Fin r) (j : Fin c) :
    (a * b) i j = sum (fun k => a i k * b k j) := rfl

private theorem add_apply (a b : Mat d r c) (i : Fin r) (j : Fin c) :
    (a + b) i j = a i j + b i j := rfl

private theorem sub_apply (a b : Mat d r c) (i : Fin r) (j : Fin c) :
    (a - b) i j = a i j - b i j := rfl

/-- Associativity for the rectangular ring matrices used in the algorithms. -/
theorem Mat.mul_assoc (a : Mat d r m) (b : Mat d m n) (s : Mat d n c) :
    (a * b) * s = a * (b * s) := by
  funext i j
  simp only [mul_apply, left_sum, right_sum, Residue.mul_assoc]
  exact sum_interchange _

private theorem distrib_left (a : Mat d r n) (b e : Mat d n c) :
    a * (b + e) = a * b + a * e := by
  funext i j
  simp only [mul_apply, add_apply, Residue.mul_add, sum_add]

private theorem distrib_right (a e : Mat d r n) (b : Mat d n c) :
    (a + e) * b = a * b + e * b := by
  have distrib (x y z : Residue d) : (x + y) * z = x*z + y*z := by
    rw [Residue.mul_comm, Residue.mul_add, Residue.mul_comm z x, Residue.mul_comm z y]
  funext i j
  simp only [mul_apply, add_apply, distrib, sum_add]

private theorem sub_eq_of_eq_add (a b c : Residue d) (h : a = c + b) : a - b = c := by
  rw [h, Residue.sub_eq_add_neg, Residue.add_assoc, Residue.add_comm b (-b),
    Residue.neg_add_cancel, Residue.add_zero]

/-- Substituting the key and ciphertext equations cancels the entire term S′ A S. -/
theorem decryption_identity (A : Mat d n n) (S E : Mat d n b)
    (S' E' : Mat d b n) (E'' M : Mat d b b) :
    let B := A * S + E
    let B' := S' * A + E'
    let C := S' * B + E'' + M
    C - B' * S = M + (S' * E + E'' - E' * S) := by
  dsimp only
  rw [distrib_left, distrib_right, Mat.mul_assoc]
  funext i j
  simp only [sub_apply, add_apply]
  apply sub_eq_of_eq_add
  rw [Residue.sub_eq_add_neg]
  calc
    _ = (M i j + ((S' * E) i j + E'' i j)) + (S' * (A * S)) i j + (0 : Residue d) :=
      by rw [Residue.add_zero]; ac_rfl
    _ = _ := by rw [← Residue.neg_add_cancel ((E' * S) i j)]; ac_rfl

variable {T : Domains} (op : Ops d n T)

/-- Eₜₒₜ = S′ E + E″ − E′ S, for the two noise seeds used in an exchange. -/
def effectiveNoise (keySeed encSeed : T.NoiseSeed) : Mat d 8 8 :=
  let (S, E) := op.keyNoise keySeed
  let (S', E', E'') := op.encNoise encSeed
  S' * E + E'' - E' * S

/-- PKE decryption decodes the encoded message shifted by exactly the effective noise. -/
theorem decrypt_encrypt_eq (a : T.SeedA) (keySeed encSeed : T.NoiseSeed) (μ : T.Message) :
    let (pk, S) := pkeKeygen op a keySeed
    decrypt op S (encrypt op pk μ encSeed) = op.decode (op.encode μ + effectiveNoise op keySeed encSeed) := by
  simp only [pkeKeygen, encrypt, decrypt, effectiveNoise]
  exact congrArg op.decode (decryption_identity (op.gen a) _ _ _ _ _ _)

/-- An honest exchange succeeds whenever the decoder recovers the chosen message
from its encoding plus the noise for this particular key and encapsulation. -/
theorem honest_agreement (fallback : T.Key) (keySeed : T.NoiseSeed) (z : T.MasterSeed)
    (μ : T.Message) (salt : T.Salt) :
    let (pk, sk) := keygen op fallback keySeed z
    let encSeed := (op.derive (op.hashPK pk) μ salt).1
    op.decode (op.encode μ + effectiveNoise op keySeed encSeed) = μ →
      let (ct, shared) := encaps op pk μ salt
      decaps op sk ct = shared := by
  dsimp only
  intro h
  have recover := decrypt_encrypt_eq op (op.matrixSeed z) keySeed
    (op.derive (op.hashPK (keygen op fallback keySeed z).1) μ salt).1 μ
  dsimp only at recover
  have hrec := recover.trans h
  simp only [keygen, encaps, decaps] at hrec ⊢
  simp [hrec]

end Frodo.Algebraic

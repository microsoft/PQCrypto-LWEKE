import SecurityProofs.Correctness.Decoding
import AlgebraicFrodoKEM
import Mathlib.Data.Matrix.Mul
import Mathlib.Algebra.BigOperators.Fin
import Mathlib.Tactic.Abel

/-! The algebraic algorithms use finite residues and compute dot products by a
left fold. This realization in mathlib's modular matrix algebra proves §4.1's
noise cancellation at the actual deterministic encryption entry point. -/
namespace Frodo.Security.PKECorrectness
open Frodo.Algebraic Decoding
noncomputable section

def matrix (A : Mat d r c) : Matrix (Fin r) (Fin c) (ZMod (2^d)) :=
  fun i j => ZMod.finEquiv _ (A i j)

private theorem matrix_injective : Function.Injective (matrix (d:=d) (r:=r) (c:=c)) := by
  intro A B he
  funext i j
  exact (ZMod.finEquiv _).injective (congrFun (congrFun he i) j)

private theorem fold_sum (x y : Fin n → Residue d) :
    Fin.foldl n (fun z i => z + x i * y i) 0 = ∑ i, x i * y i := by
  induction n with
  | zero => simp
  | succ n ih => rw [Fin.foldl_succ_last, Fin.sum_univ_castSucc, ih]

private theorem matrix_mul (A : Mat d r n) (B : Mat d n c) :
    matrix (A*B) = matrix A * matrix B := by
  funext i j
  change ZMod.finEquiv _ (Fin.foldl n (fun s k => s + A i k * B k j) 0) = _
  rw [fold_sum (A i) (fun k => B k j), map_sum]
  simp only [Matrix.mul_apply, map_mul, matrix]

private theorem matrix_add (A B : Mat d r c) : matrix (A+B) = matrix A + matrix B := by
  funext i j
  exact map_add (ZMod.finEquiv _) (A i j) (B i j)

private theorem matrix_sub (A B : Mat d r c) : matrix (A-B) = matrix A - matrix B := by
  funext i j
  exact map_sub (ZMod.finEquiv _) (A i j) (B i j)

def combinedNoise (S E : Mat d n 8) (S' E' : Mat d 8 n) (E'' : Mat d 8 8) : Mat d 8 8 :=
  S' * E + E'' - E' * S

theorem noise_cancellation (A : Mat d n n) (S E : Mat d n 8) (S' E' : Mat d 8 n)
    (E'' M : Mat d 8 8) :
    S' * (A * S + E) + E'' + M - (S' * A + E') * S =
      M + combinedNoise S E S' E' E'' := by
  apply matrix_injective
  simp only [combinedNoise, matrix_mul, matrix_add, matrix_sub,
    Matrix.mul_add, Matrix.add_mul, Matrix.mul_assoc]
  abel

/-- For fixed coins of Algorithms 5–7, the matrix passed to `decode` is
exactly the encoding plus the combined error. -/
theorem decrypt_input (op : Ops d n T) (a : T.SeedA) (r r' : T.NoiseSeed) (m : T.Message) :
    let k := pkeKeygen op a r
    let ct := encrypt op k.1 m r'
    let E := (op.keyNoise r).2
    let v := op.encNoise r'
    ct.C - ct.B' * k.2 = op.encode m + combinedNoise k.2 E v.1 v.2.1 v.2.2 := by
  cases hx : op.keyNoise r with | mk S E =>
    rcases hv : op.encNoise r' with ⟨S',E',E''⟩
    simpa only [encrypt, pkeKeygen, hx, hv] using
      noise_cancellation (op.gen a) S E S' E' E'' (op.encode m)

theorem decrypt_eq_decode_noise (op : Ops d n T) (a : T.SeedA) (r r' : T.NoiseSeed)
    (m : T.Message) :
    let k := pkeKeygen op a r
    let v := op.encNoise r'
    decrypt op k.2 (encrypt op k.1 m r') =
      op.decode (op.encode m + combinedNoise k.2 (op.keyNoise r).2 v.1 v.2.1 v.2.2) :=
  congrArg op.decode (decrypt_input op a r r' m)

private theorem dc_of_same_residue {D B : ℕ} (hBD : B ≤ D) (x y : ℤ)
    (h : (x : ZMod (2^D)) = (y : ZMod (2^D))) : dc D B x = dc D B y := by
  rcases (ZMod.intCast_eq_intCast_iff_dvd_sub x y _).mp h with ⟨t,ht⟩
  push_cast at ht
  have hy : y = x + t * (2:ℤ)^D := by linarith [mul_comm t ((2:ℤ)^D)]
  rw [hy, dc_periodic hBD]

/-- Combining the actual decryption input, the Appendix B encoding of one
cell, an integer representative of its noise, and Lemma 1 recovers its symbol. -/
theorem honest_cell (op : Ops D n T) (a : T.SeedA) (r r' : T.NoiseSeed)
    (msg : T.Message) {B : ℕ} (hBD : B ≤ D) (i j : Fin 8) (k e : ℤ)
    (hm : matrix (op.encode msg) i j = (ec D B k : ZMod (2^D)))
    (he : let v := op.encNoise r'
          matrix (combinedNoise (op.keyNoise r).1 (op.keyNoise r).2 v.1 v.2.1 v.2.2) i j =
            (e : ZMod (2^D)))
    (lo : -(stride D B : ℝ)/2 ≤ e) (hi : (e:ℝ) < (stride D B : ℝ)/2) :
    let kg := pkeKeygen op a r
    let ct := encrypt op kg.1 msg r'
    dc D B ((matrix (ct.C - ct.B' * kg.2) i j).val : ℤ) = (k : ZMod (2^B)) := by
  dsimp only
  rw [decrypt_input, matrix_add]
  apply Eq.trans (dc_of_same_residue hBD _ (ec D B k + e) ?_) (lemma1 hBD k e lo hi)
  rw [Int.cast_natCast, ZMod.natCast_zmod_val, Matrix.add_apply, Int.cast_add, hm]
  exact congrArg _ he

end
end Frodo.Security.PKECorrectness


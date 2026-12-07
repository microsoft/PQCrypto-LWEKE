import CRef_to_Lean.KEM

/-! The C kernels multiply a uint16_t and an int16_t, then assign the
accumulator to uint16_t. Connect that signed product and its intermediate
reductions with the matrix arithmetic used by the KEM. -/
namespace Frodo.DotProduct

def step (acc unsignedWord signedWord : BitVec 16) : BitVec 16 :=
  BitVec.ofInt 16 ((acc.toNat : Int) + (unsignedWord.toNat : Int) * signedWord.toInt)

theorem step_eq (acc u s : BitVec 16) : step acc u s = acc + u*s := by
  simp [step, BitVec.ofInt_add, BitVec.ofInt_mul]

def wordFold {n : Nat} (u s : Fin n → BitVec 16) (initial : BitVec 16) : BitVec 16 :=
  Fin.foldl n (fun acc k => step acc (u k) (s k)) initial

theorem reducedFold {n d : Nat} (hd : d ≤ 16) (u s : Fin n → BitVec 16)
    (initial : BitVec 16) :
    (wordFold u s initial).setWidth d =
      initial.setWidth d + Fin.foldl n
        (fun acc k => acc + (u k).setWidth d * (s k).setWidth d) 0 := by
  induction n with
  | zero => simp [wordFold, Fin.foldl_zero]
  | succ n ih =>
    unfold wordFold
    rw [Fin.foldl_succ_last, Fin.foldl_succ_last]
    simp only [step_eq, BitVec.setWidth_add _ _ hd, BitVec.setWidth_mul _ _ hd]
    have hprefix := ih (fun k => u k.castSucc) (fun k => s k.castSucc)
    unfold wordFold at hprefix
    simp only [step_eq] at hprefix
    rw [hprefix]
    exact BitVec.add_assoc _ _ _

/-- The bitmask in the two C postconditions projects to the corresponding residue. -/
theorem c_final_mask15 (x : BitVec 16) :
    x &&& 0x7fff = (x.setWidth 15).setWidth 16 := by
  apply BitVec.eq_of_toNat_eq
  simp only [BitVec.toNat_and, BitVec.toNat_setWidth]
  change x.toNat &&& (2^15 - 1) = x.toNat % (2^15) % (2^16)
  rw [Nat.and_two_pow_sub_one_eq_mod]
  omega

theorem c_final_mask16 (x : BitVec 16) : x &&& 0xffff = x.setWidth 16 := by
  rw [BitVec.setWidth_eq]
  exact BitVec.and_allOnes

def narrow {r c : Nat} (d : Nat) (m : KEM.Matrix 16 r c) : KEM.Matrix d r c :=
  fun i j => (m i j).setWidth d

/-- B·S. In the C buffer each column of S is contiguous. -/
theorem mul_bs {d r n c : Nat} (hd : d ≤ 16)
    (b : KEM.Matrix 16 r n) (s : KEM.Matrix 16 n c) (i : Fin r) (j : Fin c) :
    (wordFold (b i) (fun k => s k j) 0).setWidth d =
      KEM.mul (narrow d b) (narrow d s) i j := by
  simpa [KEM.mul, narrow] using reducedFold hd (b i) (fun k => s k j) 0

/-- S·B + E. S is the signed operand in this C kernel. -/
theorem mul_add_sb_plus_e {d r n c : Nat} (hd : d ≤ 16)
    (s : KEM.Matrix 16 r n) (b : KEM.Matrix 16 n c) (e : KEM.Matrix 16 r c)
    (i : Fin r) (j : Fin c) :
    (wordFold (fun k => b k j) (s i) (e i j)).setWidth d =
      KEM.add (KEM.mul (narrow d s) (narrow d b)) (narrow d e) i j := by
  rw [reducedFold hd, BitVec.add_comm]
  simp only [KEM.add, KEM.mul, narrow, BitVec.mul_comm]

end Frodo.DotProduct

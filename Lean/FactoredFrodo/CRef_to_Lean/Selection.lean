import CRef_to_Lean.SelectionModel

namespace Frodo.Selection

private theorem step_zero (r a b : BitVec 16) : step r a b = 0 ↔ r = 0 ∧ a = b := by
  simp [step, BitVec.or_eq_zero_iff, BitVec.xor_eq_zero_iff]

private theorem finish_mask (r : BitVec 16) : finish r = if r = 0 then 0 else 255 := by
  by_cases h : r = 0
  · subst r; decide
  rw [if_neg h]
  have rlt := r.isLt
  let a := BitVec.sshiftRight (BitVec.setWidth 32 r) 1
  have hs : (BitVec.setWidth 32 r).msb = false := by
    rw [BitVec.msb_setWidth]; simp
  have av : a.toNat = r.toNat/2 := by
    simp [a, BitVec.sshiftRight_eq_of_msb_false hs, Nat.shiftRight_eq_div_pow, Nat.mod_eq_of_lt (show r.toNat < 2^32 by omega)]
  have lowEq : ((BitVec.setWidth 32 r) &&& 1) =
      BitVec.ofNat 32 (r.toNat % 2) := by
    apply BitVec.eq_of_toNat_eq
    simp [Nat.and_one_is_mod] <;> omega
  have rn : r.toNat ≠ 0 := fun H => h (BitVec.eq_of_toNat_eq H)
  have hab : a.toNat < 32768 := by omega
  have s : ((a.setWidth 16).signExtend 32).toInt = (a.toNat : Int) := by
    rw [BitVec.toInt_signExtend_of_le (by decide), BitVec.toInt_eq_toNat_of_lt]
    · simp [Nat.mod_eq_of_lt (show a.toNat < 2^16 by omega)]
    · simp [Nat.mod_eq_of_lt (show a.toNat < 2^16 by omega)]; omega
  unfold finish
  change BitVec.setWidth 8 (BitVec.setWidth 16 (BitVec.sshiftRight ((-((a.setWidth 16).signExtend 32)) ||| -(BitVec.signExtend 32 (BitVec.setWidth 16 (r.setWidth 32 &&& 1)))) 15)) = 255
  rw [lowEq]
  rcases (show r.toNat%2 = 0 ∨ r.toNat%2 = 1 by omega) with he | he
  · rw [he]
    simp
    have hn : (a.setWidth 16).signExtend 32 ≠ BitVec.intMin 32 := by
      intro eq
      rw [eq] at s
      change (-2147483648 : Int) = _ at s
      omega
    have shift : (-(a.setWidth 16).signExtend 32).sshiftRight 15 = BitVec.allOnes 32 := by
      apply BitVec.toInt_inj.mp
      rw [BitVec.toInt_sshiftRight, BitVec.toInt_neg_of_ne_intMin hn, s, Int.shiftRight_eq_div_pow]
      change -(a.toNat : Int) / 32768 = -1
      omega
    rw [shift]
    decide
  · rw [he]
    simp
    rw [show 4294967295#32 = BitVec.allOnes 32 from rfl, BitVec.or_allOnes]
    decide

private theorem pick_zero (a b : BitVec 8) : selectByte 0 a b = a := by
  simp [selectByte]
  exact BitVec.allOnes_and

private theorem pick_ones (a b : BitVec 8) : selectByte 255 a b = b := by
  simp [selectByte]
  exact BitVec.allOnes_and

/-- All aligned pairs of mathematical words in the two C input spans agree. -/
def agrees {w : Nat} (xs : List (BitVec w × BitVec w)) : Bool :=
  xs.all fun p => p.1 == p.2

private theorem fold_zero (xs : List (BitVec 16 × BitVec 16)) (r : BitVec 16) :
    xs.foldl (fun t p => step t p.1 p.2) r = 0 ↔ r = 0 ∧ agrees xs = true := by
  induction xs generalizing r with
  | nil => simp [agrees]
  | cons p tail ih =>
    rw [List.foldl_cons, ih, step_zero]
    simp [agrees, and_assoc]

theorem verify_eq (xs : List (BitVec 16 × BitVec 16)) :
    verify xs = if agrees xs then 0 else 255 := by
  unfold verify
  simp only [finish_mask, fold_zero, true_and]

/-- Algorithm 10's two C comparisons and branchless selection, for any loop lengths.
The first byte buffer holds the candidate key and the second the secret fallback. -/
theorem rejection_key (bp c : List (BitVec 16 × BitVec 16))
    (keys : List (BitVec 8 × BitVec 8)) :
    selectKey (verify bp ||| verify c) keys =
      if agrees bp && agrees c then keys.map Prod.fst else keys.map Prod.snd := by
  rw [verify_eq, verify_eq]
  cases h : agrees bp <;> cases h' : agrees c <;>
    simp [h, h', selectKey] <;> intros <;> first | apply pick_zero | apply pick_ones

end Frodo.Selection

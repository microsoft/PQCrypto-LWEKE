import AlgebraicFrodoKEM

/-! Elementary ring identities for modular matrix arithmetic. -/
namespace Frodo.Algebraic.Residue

theorem add_assoc (a b c : Residue d) : a + b + c = a + (b + c) := by
  apply Fin.ext
  simp [Fin.val_add, Nat.add_assoc]

theorem add_comm (a b : Residue d) : a + b = b + a := by
  apply Fin.ext
  simp [Fin.val_add, Nat.add_comm]

theorem add_zero (a : Residue d) : a + 0 = a := Fin.add_zero a

theorem neg_add_cancel (a : Residue d) : -a + a = 0 := by
  apply Fin.ext
  change (((2^d - a.val + 0) % 2^d) + a.val) % 2^d = 0
  simp [Nat.sub_add_cancel (Nat.le_of_lt a.isLt)]

theorem sub_eq_add_neg (a b : Residue d) : a - b = a + -b := Fin.sub_eq_add_neg a b

theorem mul_assoc (a b c : Residue d) : a * b * c = a * (b * c) := Fin.mul_assoc a b c

theorem mul_comm (a b : Residue d) : a * b = b * a := Fin.mul_comm a b

theorem mul_one (a : Residue d) : a * 1 = a := Fin.mul_one a

theorem mul_add (a b c : Residue d) : a * (b + c) = a * b + a * c := by
  apply Fin.ext
  simp [Fin.val_mul, Fin.val_add, Nat.mul_add]

end Frodo.Algebraic.Residue

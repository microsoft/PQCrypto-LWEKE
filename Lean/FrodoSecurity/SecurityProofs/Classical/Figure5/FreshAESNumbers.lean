import SecurityProofs.Classical.Figure5.FreshMatrixAES

/-! Dyadic intervals for the normalized ideal-AES switching allowance.
The number of distinct counter blocks for a single public matrix is n²/8. -/
namespace Frodo.Security.Figure5FreshMatrixAES
open Frodo.KEM (Profile)
noncomputable section

def birthdayExponent (p : Profile) : ℕ :=
  match p.level with | .l640 => 96 | .l976 => 94 | .l1344 => 92

/-- The normalized additive term 2 choose(n²/8,2)/2¹²⁸ is strictly
between consecutive powers of two at all three dimensions. -/
theorem birthday_interval (p : Profile) :
    1/(2:ℝ)^(birthdayExponent p+1) < 2*birthday p ∧
      2*birthday p < 1/(2:ℝ)^(birthdayExponent p) := by
  rw [birthday,AESMatrix.profile_calls,Nat.choose_two_right]
  cases h : p.level <;> norm_num [birthdayExponent,h]

end
end Frodo.Security.Figure5FreshMatrixAES

import SecurityProofs.PKE.Theorem3

/-! A property of abstract games relevant to the constants in Theorem 3.
In this example real one-bit masks are always zero and ideal masks are
uniform. A ciphertext is the challenge bit XOR the mask. This experiment
makes no assumption about LWE or any concrete Frodo distribution. -/

namespace Frodo.Security.Normalization
open Hybrid PKE

noncomputable section

def toyGame (mask : PMF Bool) : PMF Bool := do
  let b ← coin
  let v ← mask
  return (b ^^ v) == b

private theorem test_fair (T : Bool → PMF Bool) :
    win (coin.bind T) = (win (T false) + win (T true)) / 2 := by
  rw [win, PMF.bind_apply, tsum_fintype, ENNReal.toReal_sum]
  · simp only [coin, PMF.uniformOfFintype_apply, Fintype.card_bool, Nat.cast_ofNat, ENNReal.toReal_mul,
      ENNReal.toReal_inv, ENNReal.toReal_ofNat, Fintype.sum_bool, win]
    ring
  · intro i _
    exact ENNReal.mul_ne_top (PMF.apply_ne_top _ _) (PMF.apply_ne_top _ _)

theorem toy_real : win (toyGame (PMF.pure false)) = 1 := by
  have h (b : Bool) : PMF.pure ((b ^^ false) == b) = (PMF.pure true : PMF Bool) := by
    cases b <;> rfl
  change win (coin.bind (fun b => (PMF.pure false).bind
    (fun v => PMF.pure ((b ^^ v) == b)))) = 1
  simp [h, win]

theorem toy_ideal : win (toyGame coin) = 1/2 := by
  change win (coin.bind (fun b => coin.bind (fun v => PMF.pure ((b ^^ v) == b)))) = 1/2
  rw [test_fair, test_fair, test_fair]
  norm_num [win, PMF.pure_apply]

private theorem win_le (p : PMF Bool) : win p ≤ 1 := by
  simpa [win] using ENNReal.toReal_mono (by simp) (p.coe_le_one true)

/-- Every randomized computation on one supplied mask has raw distinguishing
advantage at most one half, independent of its internal running time. -/
theorem one_mask_bound (T : Bool → PMF Bool) :
    |win ((PMF.pure false).bind T) - win (coin.bind T)| ≤ 1/2 := by
  rw [PMF.pure_bind, test_fair, abs_le]
  have h₀ := win_le (T false)
  have h₁ := win_le (T true)
  have l₀ := ENNReal.toReal_nonneg (a := T false true)
  have l₁ := ENNReal.toReal_nonneg (a := T true true)
  change 0 ≤ win (T false) at l₀
  change 0 ≤ win (T true) at l₁
  constructor <;> linarith

/-- Replacing the winning bias by twice the winning bias cannot preserve
the same constant in a general one-sample postprocessing argument. -/
theorem no_unit_factor (T : Bool → PMF Bool) :
    |win ((PMF.pure false).bind T) - win (coin.bind T)| <
      2 * |win (toyGame (PMF.pure false)) - 1/2| := by
  rw [toy_real]
  apply lt_of_le_of_lt (one_mask_bound T)
  rw [abs_of_nonneg (by norm_num)]
  norm_num

end
end Frodo.Security.Normalization

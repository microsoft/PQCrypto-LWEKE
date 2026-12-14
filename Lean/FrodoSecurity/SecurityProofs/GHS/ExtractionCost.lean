import Mathlib.Data.Nat.Choose.Basic
import Mathlib.Basic.Real.Basic
import Mathlib.Tactic.Linarith

/-! Compare the extraction bound after mixing with a random guess to
the four terms in the printed GHS Theorem 8. -/
namespace Frodo.Security.GHS.Theorem8
noncomputable section

/-- The positive excess of the mixed extraction bound over the printed bound.
All differences are taken in the reals, including differences of query costs. -/
def correction (u cap q qH qD messages salts : ℕ) (batch residual delta : ℝ) : ℝ :=
  max 0 ((batch + residual +
    ((cap : ℝ) * qD - 3 * (u : ℝ) * cap.choose 2) / ((messages : ℝ) * salts) -
    (2 * (q : ℝ) - qH) / messages - (1 - (1 - (1 : ℝ) / messages) ^ cap) - 2 * delta) / 2)

/-- Criterion for the mixed upper bound to fit within the printed expression. -/
theorem correction_eq_zero_iff (u cap q qH qD messages salts : ℕ) (batch residual delta : ℝ) :
    correction u cap q qH qD messages salts batch residual delta = 0 ↔
      batch + residual + (cap : ℝ) * qD / ((messages : ℝ) * salts) + (qH : ℝ) / messages ≤
        3 * (u : ℝ) * cap.choose 2 / ((messages : ℝ) * salts) + 2 * (q : ℝ) / messages +
        (1 - (1 - (1 : ℝ) / messages) ^ cap) + 2 * delta := by
  rw [correction, max_eq_left_iff, div_le_iff₀ (by norm_num : (0 : ℝ) < 2), zero_mul]
  simp only [div_eq_mul_inv]
  constructor <;> intro h <;> linarith only [h]

theorem corrected_ineq {u cap q qH qD messages salts : ℕ} {I W W0 batch residual delta : ℝ}
    (bound : 2 * I ≤ W0 + (qH : ℝ) / messages + batch +
      ((u : ℝ) * cap.choose 2 + (cap : ℝ) * qD) / ((messages : ℝ) * salts) + residual)
    (mix : W = (W0 + (1 - (1 - (1 : ℝ) / messages) ^ cap)) / 2) :
    I ≤ 2 * (u : ℝ) * cap.choose 2 / ((messages : ℝ) * salts) + (q : ℝ) / messages +
      W + delta + correction u cap q qH qD messages salts batch residual delta := by
  unfold correction
  refine le_trans ?_ (add_le_add le_rfl (le_max_right _ _))
  simp only [div_eq_mul_inv] at bound mix ⊢
  linarith only [bound, mix]

end
end Frodo.Security.GHS.Theorem8

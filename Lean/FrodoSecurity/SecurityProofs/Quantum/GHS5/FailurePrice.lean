import SecurityProofs.Quantum.GHS5.Average

/-! Failure bound for the solver in the GHS explicit-rejection reduction. -/
namespace Frodo.Security.GHS5
noncomputable section

def failurePrice (g d : ℕ) (δ ε T : ℝ) : ℝ :=
  (g * (2 * Real.sqrt 2 * Real.sqrt δ) +
    d * (2 * Real.sqrt ε + 2 * Real.sqrt (T*ε)))^2

/-- Isolate a correctness term with leading coefficient ten. The
remaining charge depends on spreadness and salt multiplicity. -/
theorem failurePrice_le (g d : ℕ) (δ ε T : ℝ) (hδ : 0 ≤ δ) (hε : 0 ≤ ε) (hT : 0 ≤ T) :
    failurePrice g d δ ε T ≤ 10*g^2*δ + 40*d^2*ε*(1+T) := by
  have young (x y : ℝ) : (x+y)^2 ≤ 5/4*x^2 + 5*y^2 := by
    nlinarith only [sq_nonneg (x-4*y)]
  have occ : (2 * Real.sqrt ε + 2 * Real.sqrt (T*ε))^2 ≤ 8*ε*(1+T) := by
    nlinarith only [sq_nonneg (Real.sqrt ε - Real.sqrt (T*ε)), Real.sq_sqrt hε,
      Real.sq_sqrt (mul_nonneg hT hε)]
  unfold failurePrice
  apply (young _ _).trans
  rw [mul_pow,mul_pow,mul_pow,Real.sq_sqrt (by norm_num : (0:ℝ) ≤ 2),
    Real.sq_sqrt hδ,mul_pow]
  apply (add_le_add le_rfl (mul_le_mul_of_nonneg_left
    (mul_le_mul_of_nonneg_left occ (sq_nonneg _)) (by norm_num : (0:ℝ) ≤ 5))).trans_eq
  ring

end
end Frodo.Security.GHS5

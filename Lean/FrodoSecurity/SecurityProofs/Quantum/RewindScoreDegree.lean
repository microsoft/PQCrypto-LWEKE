import SecurityProofs.Quantum.RewindIND
import SecurityProofs.Quantum.LimitedQuery

/-! The probability of a successful amplified monitor is a polynomial
in the probability of an unamplified hit. The odd sine is squared, so
the angle may be eliminated by the cosine recurrence, also at 0 and 1. -/
namespace Frodo.Security.QuantumPuncture.Rewind.Degree
open QuantumLimitedTables
open scoped Classical
noncomputable section
variable {X Y : Type}

private theorem scale {n : ℕ} {p : (X → Y) → ℂ} (c : ℂ) (h : Local X Y n p) :
    Local X Y n (fun f => c * p f) := by
  simpa only [Nat.zero_add] using prod (constant (X:=X) (Y:=Y) 0 c) h

private theorem cosine_step (x : ℝ) (j : ℕ) :
    Real.cos (((j+2:ℕ):ℝ) * x) =
      2 * (Real.cos (((j+1:ℕ):ℝ) * x) * Real.cos x) + -1 * Real.cos ((j:ℝ) * x) := by
  have left : ((j+2:ℕ):ℝ) * x = ((j+1:ℕ):ℝ) * x + x := by push_cast; ring
  have right : ((j+1:ℕ):ℝ) * x - x = (j:ℝ) * x := by push_cast; ring
  rw [left,← right,Real.cos_add,Real.cos_sub]
  ring

private theorem cosine {n : ℕ} (x : (X → Y) → ℝ)
    (deg : Local X Y n (fun f => (Real.cos (x f) : ℂ))) (j : ℕ) :
    Local X Y (j*n) (fun f => (Real.cos ((j:ℝ) * x f) : ℂ)) := by
  induction j using Nat.twoStepInduction with
  | zero => simpa using (constant (X:=X) (Y:=Y) 0 1)
  | one => simpa using deg
  | more j h₀ h₁ =>
    simp only [cosine_step,Complex.ofReal_add,Complex.ofReal_mul,Complex.ofReal_neg,
      Complex.ofReal_one,Complex.ofReal_ofNat]
    apply Local.add
    · rw [Nat.succ_mul (j+1)]
      exact scale 2 (prod h₁ deg)
    · exact widen (scale (-1) h₀) (Nat.mul_le_mul_right _ (by omega))

/-- With j iterations, the degree of the score is at most 2j+1 times the
degree of the original score. -/
private theorem odd_term (n : ℕ) (p : (X → Y) → ℝ) (ok : ∀ f, 0 ≤ p f ∧ p f ≤ 1)
    (deg : Local X Y n (fun f => (p f : ℂ))) (j : ℕ) :
    Local X Y ((2*j+1)*n) (fun f =>
      ((Real.sin ((2 * (j:ℝ) + 1) * Real.arcsin (Real.sqrt (p f))) ^ 2 : ℝ) : ℂ)) := by
  let θ := fun f => Real.arcsin (Real.sqrt (p f))
  have base : Local X Y n (fun f => (Real.cos (2 * θ f) : ℂ)) := by
    have eq (f) : (Real.cos (2 * θ f) : ℂ) = 1 + (-2) * (p f : ℂ) := by
      have hf := Real.sin_arcsin (show -1 ≤ Real.sqrt (p f) by linarith [Real.sqrt_nonneg (p f)])
        (Real.sqrt_le_one.mpr (ok f).2)
      have sin : Real.sin (θ f)^2 = p f := by rw [show Real.sin (θ f) = _ from hf,Real.sq_sqrt (ok f).1]
      rw [Real.sin_sq_eq_half_sub] at sin
      have step : Real.cos (2 * θ f) = 1 + (-2) * p f := by linarith
      rw [step]
      push_cast
      rfl
    simp only [eq]
    exact Local.add (constant _ 1) (scale (-2) deg)
  have term (f) :
      ((Real.sin ((2 * (j:ℝ) + 1) * θ f) ^ 2 : ℝ) : ℂ) =
      1/2 + (-1/2) * (Real.cos (((2*j+1:ℕ):ℝ) * (2 * θ f)) : ℂ) := by
    rw [Real.sin_sq_eq_half_sub]
    push_cast
    rw [show 2 * ((2 * (j:ℂ) + 1) * (θ f:ℂ)) = (2 * (j:ℂ) + 1) * (2 * (θ f:ℂ)) by ring]
    ring
  change Local X Y _ (fun f => ((Real.sin ((2 * (j:ℝ) + 1) * θ f) ^ 2 : ℝ) : ℂ))
  simp only [term]
  exact Local.add (constant _ _) (scale _ (cosine (fun f => 2 * θ f) base (2*j+1)))

/-- Uniform averaging over all j below L requires the largest of the per-j
degrees. At L = 0 the sum is empty and the score is constant. -/
theorem success (L n : ℕ) (p : (X → Y) → ℝ) (ok : ∀ f, 0 ≤ p f ∧ p f ≤ 1)
    (deg : Local X Y n (fun f => (p f : ℂ))) :
    Local X Y ((2*L-1)*n) (fun f => (RewindAmplify.success L (p f):ℂ)) := by
  simp only [RewindAmplify.success,RewindAmplify.average,Complex.ofReal_div,
    Complex.ofReal_sum]
  simp only [div_eq_inv_mul]
  apply scale
  apply QuantumLimitedTables.sum
  intro j hj
  have lt := Finset.mem_range.mp hj
  exact widen (odd_term n p ok deg j) (Nat.mul_le_mul_right _ (by omega))

end
end Frodo.Security.QuantumPuncture.Rewind.Degree

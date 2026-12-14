import SecurityProofs.Quantum.GHS5.FailurePrice
import SecurityProofs.Quantum.GHS5.Theorem5

/-! Absorb the spreadness cost of the failure solver into the
disruption term of GHS Theorem 5. -/
namespace Frodo.Security.GHS5

theorem absorb (γ δ T : ℝ) (g d : ℕ) (hγ : 8 ≤ γ) (hδ : 0 ≤ δ) (hT : 0 ≤ T)
    (cap : T ≤ 2) :
    failurePrice g d δ ((2:ℝ)^(-γ)) T + jointPrice ((2:ℝ)^(-γ)) g d T ≤
      10*g^2*δ + disruption γ g d := by
  let ε := (2:ℝ)^(-γ)
  have lo : 0 ≤ ε := by unfold ε; positivity
  have root : Real.sqrt ε = (2:ℝ)^(-γ/2) := by
    rw [Real.sqrt_eq_rpow]
    unfold ε
    rw [←Real.rpow_mul (by norm_num : (0:ℝ) ≤ 2)]
    ring_nf
  have small : Real.sqrt ε ≤ 1/16 := by
    rw [root]
    calc
      _ ≤ (2:ℝ)^(-(4:ℝ)) :=
        Real.rpow_le_rpow_of_exponent_le (by norm_num) (by linarith only [hγ])
      _ = 1/16 := by norm_num [Real.rpow_neg]
  have d2 : (d : ℝ) ≤ d^2 := by
    by_cases h : d = 0
    · simp [h]
    have one : (1:ℝ) ≤ d := by exact_mod_cast Nat.one_le_iff_ne_zero.mpr h
    nlinarith
  have sd : Real.sqrt (d:ℝ) ≤ d := Real.sqrt_le_iff.mpr ⟨by positivity,d2⟩
  have salt : T + 2*Real.sqrt 2 ≤ 5 := by
    have h : Real.sqrt 2 ≤ 3/2 := Real.sqrt_le_iff.mpr ⟨by norm_num,by norm_num⟩
    linarith
  have extra : 40 * (d:ℝ)^2 * ε * (1+T) ≤ 8 * (d:ℝ)^2 * Real.sqrt ε := by
    calc
      _ = 40 * (d:ℝ)^2 * (Real.sqrt ε * Real.sqrt ε) * (1+T) := by
        rw [Real.mul_self_sqrt lo]
      _ ≤ 40 * (d:ℝ)^2 * (1/16 * Real.sqrt ε) * (1+2) := by gcongr
      _ = 15/2 * (d:ℝ)^2 * Real.sqrt ε := by ring
      _ ≤ _ := by gcongr; norm_num
  have joint : jointPrice ε g d T ≤
      8 * ((g:ℝ)*d + (d:ℝ)^2*5) * Real.sqrt ε := by
    rw [jointPrice_eq]
    gcongr
  apply (add_le_add (failurePrice_le g d δ ε T hδ lo hT) joint).trans
  rw [disruption,←root,add_assoc]
  apply add_le_add le_rfl
  apply (add_le_add extra le_rfl).trans
  calc
    _ = (8 * (g:ℝ) * d + 48 * (d:ℝ)^2) * Real.sqrt ε := by ring
    _ ≤ (12 * (g:ℝ) * d + 48 * (d:ℝ)^2) * Real.sqrt ε := by gcongr; norm_num
    _ = _ := by ring

end Frodo.Security.GHS5

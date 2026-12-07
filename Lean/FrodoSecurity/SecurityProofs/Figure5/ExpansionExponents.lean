import SecurityProofs.Correctness.SamplerLaw

/-! Explicit profile exponents for the union bound over every 128-bit
public matrix seed and every ordered pair of distinct encryption seeds. -/
namespace Frodo.Security.Figure5Expansion
open Frodo Frodo.KEM Spreadness
open scoped Classical ENNReal
noncomputable section

/-- Binary exponent after accounting for all matrix seeds and both
encryption seeds in the ordered-pair union bound. -/
def exceptionBits (p : Profile) : ℕ :=
  match p.level,p.variant with
  | .l640,.standard => 9600
  | .l640,.ephemeral => 9856
  | .l976,.standard => 14720
  | .l976,.ephemeral => 15104
  | .l1344,.standard => 9600
  | .l1344,.ephemeral => 10112

theorem gamma_split (p : Profile) :
    (128+2*(8*p.seedSEBytes)) + exceptionBits p = gamma (SamplerLaw.level p) := by
  obtain ⟨l,v,g⟩ := p
  cases l <;> cases v <;> cases g <;> decide

theorem exceptionBits_min (p : Profile) : 9600 ≤ exceptionBits p := by
  obtain ⟨l,v,g⟩ := p
  cases l <;> cases v <;> cases g <;> decide

theorem exception_formula (p : Profile) :
    (2:ℝ)^128 * ((2:ℝ)^(8*p.seedSEBytes))^2 / (2:ℝ)^gamma (SamplerLaw.level p) =
      1/(2:ℝ)^exceptionBits p := by
  rw [← gamma_split,pow_add,← pow_mul,show 2*(8*p.seedSEBytes)=8*p.seedSEBytes*2 by omega,pow_add]
  field_simp

theorem exception_compact (p : Profile) :
    (2:ℝ)^(128+2*(8*p.seedSEBytes)) / (2:ℝ)^gamma (SamplerLaw.level p) =
      1/(2:ℝ)^exceptionBits p := by
  simpa only [pow_add,pow_mul,show 2*(8*p.seedSEBytes)=8*p.seedSEBytes*2 by omega] using exception_formula p

theorem exception_uniform (p : Profile) :
    1/(2:ℝ)^exceptionBits p ≤ 1/(2:ℝ)^9600 := by
  apply one_div_le_one_div_of_le (by positivity)
  exact pow_le_pow_right₀ (by norm_num) (exceptionBits_min p)

theorem exception_formula_ENNReal (p : Profile) :
    (2:ℝ≥0∞)^128 * ((2:ℝ≥0∞)^(8*p.seedSEBytes))^2 * ((2:ℝ≥0∞)^gamma (SamplerLaw.level p))⁻¹ =
      ((2:ℝ≥0∞)^exceptionBits p)⁻¹ := by
  have fin (n : ℕ) : (2:ℝ≥0∞)^n ≠ ⊤ := ENNReal.pow_ne_top (by norm_num)
  have nz (n : ℕ) : (2:ℝ≥0∞)^n ≠ 0 := pow_ne_zero _ (by norm_num)
  apply (ENNReal.toReal_eq_toReal_iff' (ENNReal.mul_ne_top (ENNReal.mul_ne_top (fin _) (ENNReal.pow_ne_top (fin _))) (ENNReal.inv_ne_top.mpr (nz _))) (ENNReal.inv_ne_top.mpr (nz _))).mp
  simpa only [ENNReal.toReal_mul,ENNReal.toReal_pow,ENNReal.toReal_ofNat,ENNReal.toReal_inv,
    one_div,div_eq_mul_inv,one_mul] using exception_formula p

end
end Frodo.Security.Figure5Expansion

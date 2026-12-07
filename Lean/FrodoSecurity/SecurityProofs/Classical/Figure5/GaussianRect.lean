import SecurityProofs.AppendixC.NoiseOWGaussian
import Mathlib.Analysis.Real.Pi.Bounds
import Mathlib.MeasureTheory.Measure.Real

/-! Computable lower enclosures for the rounded Gaussian bins. On each
dyadic subinterval use a lower bound for the density at its farthest
endpoint. All table-building arithmetic is rational. -/
namespace Frodo.Security.Figure5GaussianRect
open MeasureTheory ProbabilityTheory NoiseOWGaussian
open Frodo.KEM (Profile)
open scoped ENNReal NNReal

def sd (p : Profile) : ℚ :=
  match p.level with | .l640 => 28/10 | .l976 => 23/10 | .l1344 => 14/10

theorem sd_eq (p : Profile) : (sd p : ℝ) = sigma p := by
  rcases p with ⟨l,v,g⟩; cases l <;> norm_num [sd,sigma]

theorem sd_pos (p : Profile) : 0 < sd p := by
  rcases p with ⟨l,v,g⟩; cases l <;> norm_num [sd]

def expLower (x : ℚ) (n : ℕ) : ℚ :=
  (max 0 (1-x/(n+1:ℕ)))^(n+1)

private theorem expLower_le (x : ℚ) (n : ℕ) : (expLower x n : ℝ) ≤ Real.exp (-(x:ℝ)) := by
  let t : ℝ := -(x:ℝ)/(n+1:ℕ)
  have base : max (0:ℝ) (1-(x:ℝ)/(n+1:ℕ)) ≤ Real.exp t :=
    max_le (Real.exp_pos _).le (by simpa only [t,neg_div,sub_eq_add_neg,add_comm] using Real.add_one_le_exp t)
  have hn : (n+1:ℝ) ≠ 0 := by positivity
  have eq : ((n+1:ℕ):ℝ) * t = -(x:ℝ) := by unfold t; push_cast; field_simp
  simpa only [expLower,Rat.cast_pow,Rat.cast_max,Rat.cast_zero,Rat.cast_sub,Rat.cast_one,Rat.cast_div,
    Rat.cast_natCast,← Real.exp_nat_mul, eq] using pow_le_pow_left₀ (le_max_left _ _) base (n+1)

/-- A certified upper bound for sqrt(2π). -/
def normUpper : ℚ := 250662827463100050243 / 100000000000000000000

theorem norm_le : Real.sqrt (2*Real.pi) ≤ (normUpper:ℝ) := by
  apply Real.sqrt_le_iff.mpr
  constructor
  · norm_num [normUpper]
  · calc
      (2:ℝ)*Real.pi ≤ 2*3.14159265358979323847 := by linarith [Real.pi_lt_d20]
      _ ≤ _ := by norm_num [normUpper]

def density (p : Profile) (n : ℕ) (l h : ℚ) : ℚ :=
  let a := max |l| |h|
  expLower (a^2/(2*(sd p)^2)) n / (normUpper * sd p)

private theorem density_le (p : Profile) (n : ℕ) (l h : ℚ) (x : ℝ) (hx : x ∈ Set.Ico (l:ℝ) (h:ℝ)) :
    (density p n l h:ℝ) ≤ gaussianPDFReal 0 ⟨(sigma p)^2,by positivity⟩ x := by
  let a := max |l| |h|
  have hn : 0 < (normUpper:ℝ) := by norm_num [normUpper]
  have hp : 0 < (sd p:ℝ) := by exact_mod_cast sd_pos p
  have ax : |x| ≤ (a:ℝ) := by
    rw [abs_le]
    dsimp only [a]
    push_cast
    obtain ⟨hl,hr⟩ := hx
    constructor
    · linarith [le_max_left |(l:ℝ)| |(h:ℝ)|,neg_abs_le (l:ℝ)]
    · linarith [le_max_right |(l:ℝ)| |(h:ℝ)|,le_abs_self (h:ℝ)]
  have exp := expLower_le (a^2/(2*(sd p)^2)) n
  push_cast at exp
  have sq : x^2 ≤ (a:ℝ)^2 := by simpa only [sq_abs] using pow_le_pow_left₀ (abs_nonneg x) ax 2
  have exp' : (expLower (a^2/(2*(sd p)^2)) n:ℝ) ≤ Real.exp (-(x^2)/(2*(sd p:ℝ)^2)) := by
    apply exp.trans (Real.exp_le_exp.mpr ?_)
    simp only [neg_div]
    exact neg_le_neg (div_le_div_of_nonneg_right sq (by positivity))
  have den : Real.sqrt (2*Real.pi*(sd p:ℝ)^2) = Real.sqrt (2*Real.pi)*(sd p:ℝ) := by
    rw [Real.sqrt_mul (by positivity),Real.sqrt_sq hp.le]
  unfold gaussianPDFReal
  rw [← sd_eq p]
  change _ ≤ (Real.sqrt (2*Real.pi*(sd p:ℝ)^2))⁻¹*Real.exp (-((x-0)^2)/(2*(sd p:ℝ)^2))
  rw [den,sub_zero,← div_eq_inv_mul]
  change ((expLower (a^2/(2*(sd p)^2)) n / (normUpper*sd p) : ℚ) : ℝ) ≤ _
  rw [Rat.cast_div,Rat.cast_mul]
  apply div_le_div₀ (by positivity) exp' (by positivity) (mul_le_mul_of_nonneg_right norm_le hp.le)

def cell (p : Profile) (n : ℕ) (l h : ℚ) : ℕ → ℚ
  | 0 => density p n l h * (h-l)
  | k+1 => let m := (l+h)/2; cell p n l m k + cell p n m h k

def bin (p : Profile) (n depth : ℕ) (z : ℤ) : ℚ :=
  cell p n ((z:ℚ)-1/2) ((z:ℚ)+1/2) depth

theorem cell_nonneg (p : Profile) (n : ℕ) (l h : ℚ) (lh : l ≤ h) (k : ℕ) : 0 ≤ cell p n l h k := by
  induction k generalizing l h with
  | zero =>
    apply mul_nonneg _ (sub_nonneg.mpr lh)
    unfold density expLower
    apply div_nonneg (pow_nonneg (le_max_left _ _) _)
    exact mul_nonneg (by norm_num [normUpper]) (sd_pos p).le
  | succ k ih => exact add_nonneg (ih _ _ (by linarith)) (ih _ _ (by linarith))

private theorem cell_le (p : Profile) (n : ℕ) (l h : ℚ) (lh : l ≤ h) (k : ℕ) :
    (cell p n l h k : ℝ) ≤ (gaussianReal 0 ⟨(sigma p)^2, by positivity⟩).real
       (Set.Ico (l:ℝ) (h:ℝ)) := by
  let v : ℝ≥0 := ⟨(sigma p)^2,by positivity⟩
  change _ ≤ (gaussianReal 0 v).real _
  induction k generalizing l h with
  | zero =>
    have hp : 0 < sigma p := by rw [← sd_eq]; exact_mod_cast sd_pos p
    have hv : v ≠ 0 := by
      have : (0 : ℝ) < (v : ℝ) := by dsimp [v]; exact sq_pos_of_pos hp
      exact NNReal.coe_ne_zero.mp (ne_of_gt this)
    rw [Measure.real,gaussianReal_apply_eq_integral _ hv,ENNReal.toReal_ofReal
      (integral_nonneg fun x => gaussianPDFReal_nonneg _ _ _)]
    have en := setIntegral_ge_of_const_le (μ := volume) measurableSet_Ico
      (s := Set.Ico (l : ℝ) (h : ℝ)) (by simp [Real.volume_Ico])
      (density_le p n l h) (integrable_gaussianPDFReal 0 v).integrableOn
    rw [Real.volume_real_Ico_of_le (by exact_mod_cast lh)] at en
    simpa only [cell, Rat.cast_mul, Rat.cast_sub, smul_eq_mul, mul_comm] using en
  | succ k ih =>
    let m := (l+h)/2
    have lm : l ≤ m := by dsimp [m]; linarith
    have mh : m ≤ h := by dsimp [m]; linarith
    have join := Set.Ico_union_Ico_eq_Ico (a := (l:ℝ)) (b := (m:ℝ)) (c := (h:ℝ))
      (by exact_mod_cast lm) (by exact_mod_cast mh)
    rw [← join, measureReal_union Set.Ico_disjoint_Ico_same measurableSet_Ico]
    simpa only [cell, Rat.cast_add] using add_le_add (ih l m lm) (ih m h mh)

theorem bin_nonneg (p : Profile) (n depth : ℕ) (z : ℤ) : 0 ≤ bin p n depth z :=
  cell_nonneg p n _ _ (by linarith) depth

theorem bin_le (p : Profile) (n depth : ℕ) (z : ℤ) :
    (bin p n depth z : ℝ) ≤ (law (scale p) z).toReal := by
  rw [target_atom]
  simpa [bin,Measure.real] using cell_le p n ((z:ℚ)-1/2) ((z:ℚ)+1/2) (by linarith) depth

end Frodo.Security.Figure5GaussianRect

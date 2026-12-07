import Mathlib.Analysis.Complex.ExponentialBounds
import Mathlib.Analysis.SpecialFunctions.Pow.Real
import Mathlib.Tactic.Linarith
import Mathlib.Tactic.Ring

/-! # The worked Frodo-640 inequality in Appendix C.1.1

Lean proves a strict counter-bound for the numerical expression printed
immediately below Equation (7). The separate rational interval checker
encloses its bit value more tightly and verifies the Gaussian input table.
-/
namespace Frodo.Security.CheckedNumerics
noncomputable section

private def pow2 (x : ℝ) := (2 : ℝ) ^ x
private theorem pow2_pos (x : ℝ) : 0 < pow2 x := Real.rpow_pos_of_pos (by norm_num) _
private theorem pow2_sub (x y : ℝ) : pow2 (x-y) = pow2 x / pow2 y :=
  Real.rpow_sub (by norm_num) _ _
private theorem log_pow2 (x : ℝ) : Real.log (pow2 x) = x * Real.log 2 := by
  unfold pow2; rw [Real.log_rpow (by norm_num)]

private def inner640 : ℝ :=
  ((pow2 (-15) + pow2 (-32)) / pow2 128 + pow2 (-512-32) +
    pow2 (-18) * pow2 (-138.7) + 2 * pow2 (-134.5)) * Real.exp (20544 * 0.0000324)

private def tail640 : ℝ :=
  pow2 (-32) * pow2 (-138.7) + pow2 (-18) / pow2 128

/-- The literal real number used on the penultimate line of the worked example. -/
def printedRHS640 : ℝ := 2 * (inner640 ^ (0.995:ℝ) + tail640)

/-- With the same rounded inputs, keep the factor t^(-1/200) for t ≥ 2^32. -/
def correctedRHS640 : ℝ := 2 * (pow2 (-32/200) * inner640 ^ (0.995:ℝ) + tail640)

/-- The displayed upper bound on this literal real number is false. -/
theorem printed_rhs_exceeds_claim : (2:ℝ)^(-130.876:ℝ) < printedRHS640 := by
  have hten : pow2 10 = 1024 := by
    change (2:ℝ) ^ ((10:ℕ):ℝ) = 1024
    rw [Real.rpow_natCast]
    norm_num
  have hmain : 2 * pow2 (-134.5) = pow2 (-133.5) := by
    change (2:ℝ) * 2^(-134.5:ℝ) = 2^(-133.5:ℝ)
    rw [show (-133.5:ℝ) = 1 + (-134.5) by norm_num, Real.rpow_add (by norm_num), Real.rpow_one]
  have hsmall : pow2 (-133.5) / 1024 ≤ pow2 (-15) / pow2 128 := by
    rw [← hten, ← pow2_sub, ← pow2_sub]
    exact Real.rpow_le_rpow_of_exponent_le (by norm_num) (by norm_num)
  let bracket := pow2 (-133.5) * (1 + 1/1024)
  have hbr : 0 < bracket := mul_pos (pow2_pos _) (by norm_num)
  have hfirst : bracket ≤ (pow2 (-15) + pow2 (-32)) / pow2 128 + pow2 (-512-32) +
       pow2 (-18) * pow2 (-138.7) + 2 * pow2 (-134.5) := by
    rw [hmain, add_div]
    calc
      bracket = pow2 (-133.5) / 1024 + pow2 (-133.5) := by dsimp [bracket]; ring
      _ ≤ pow2 (-15) / pow2 128 + pow2 (-133.5) := by linarith [hsmall]
      _ ≤ _ := by
        have h1 : 0 ≤ pow2 (-32) / pow2 128 := div_nonneg (pow2_pos _).le (pow2_pos _).le
        have h2 : 0 ≤ pow2 (-512 - 32) := (pow2_pos _).le
        have h3 : 0 ≤ pow2 (-18) * pow2 (-138.7) := mul_nonneg (pow2_pos _).le (pow2_pos _).le
        have h12 : pow2 (-15) / pow2 128 ≤ pow2 (-15) / pow2 128 + pow2 (-32) / pow2 128 +
            pow2 (-512 - 32) + pow2 (-18) * pow2 (-138.7) :=
          ((le_add_of_nonneg_right h1).trans (le_add_of_nonneg_right h2)).trans
            (le_add_of_nonneg_right h3)
        exact add_le_add_left h12 (pow2 (-133.5))
  let e := Real.exp (20544 * 0.0000324)
  have he : 0 < e := Real.exp_pos _
  have hlog : pow2 (-130.876) < 2 * (bracket * e) ^ (0.995:ℝ) := by
    apply (Real.log_lt_log_iff (pow2_pos _) (mul_pos (by norm_num)
      (Real.rpow_pos_of_pos (mul_pos hbr he) _))).mp
    unfold bracket e
    rw [log_pow2, Real.log_mul (by norm_num) (ne_of_gt (Real.rpow_pos_of_pos (mul_pos hbr he) _)),
      Real.log_rpow (mul_pos hbr he), Real.log_mul hbr.ne' he.ne',
      Real.log_mul (pow2_pos _).ne' (by norm_num), Real.log_exp, log_pow2]
    have hl := Real.one_sub_inv_le_log_of_pos (x:=(1:ℝ) + 1/1024) (by norm_num)
    norm_num1 at hl
    norm_num1
    linarith only [hl, Real.log_two_lt_d9]
  apply hlog.trans_le
  unfold printedRHS640 inner640 tail640
  have h := Real.rpow_le_rpow (mul_pos hbr he).le (mul_le_mul_of_nonneg_right hfirst he.le)
    (show (0:ℝ) ≤ 0.995 by norm_num)
  dsimp [e] at *
  linarith only [h, mul_pos (pow2_pos (-32)) (pow2_pos (-138.7)),
    div_pos (pow2_pos (-18)) (pow2_pos 128)]

private theorem pow2_add (x y : ℝ) : pow2 (x+y) = pow2 x * pow2 y :=
  Real.rpow_add (by norm_num) _ _
private theorem pow2_mono {x y : ℝ} (h : x ≤ y) : pow2 x ≤ pow2 y :=
  Real.rpow_le_rpow_of_exponent_le (by norm_num) h

/-- With the stated gate lower bound, the corrected evaluation certifies
more than 131 bits under the numerical inputs in the worked example. -/
theorem retained_time_certifies_131 : correctedRHS640 < (2:ℝ)^(-131:ℝ) := by
  let unit := pow2 (-133.5) / 512
  have h9 : pow2 9 = 512 := by
    change (2:ℝ) ^ ((9:ℕ):ℝ) = 512; rw [Real.rpow_natCast]; norm_num
  have small (x : ℝ) (h : x ≤ -142.5) : pow2 x ≤ unit := by
    dsimp [unit]
    rw [← h9, ← pow2_sub]; apply pow2_mono; linarith
  have hmain : 2 * pow2 (-134.5) = pow2 (-133.5) := by
    change (2:ℝ) * 2^(-134.5:ℝ) = 2^(-133.5:ℝ)
    rw [show (-133.5:ℝ) = 1 + (-134.5) by norm_num, Real.rpow_add (by norm_num), Real.rpow_one]
  let base := pow2 (-133.5) * (1+1/128)
  let e := Real.exp (20544 * 0.0000324)
  have he : 0 < e := Real.exp_pos _
  have basepos : 0 < base := mul_pos (pow2_pos _) (by norm_num)
  have innerpos : 0 ≤ inner640 := by
    unfold inner640; apply mul_nonneg _ he.le
    exact add_nonneg (add_nonneg (add_nonneg (div_nonneg
      (add_nonneg (pow2_pos _).le (pow2_pos _).le) (pow2_pos _).le) (pow2_pos _).le)
      (mul_nonneg (pow2_pos _).le (pow2_pos _).le)) (mul_nonneg (by norm_num) (pow2_pos _).le)
  have hi : inner640 ≤ base * e := by
    apply mul_le_mul_of_nonneg_right _ he.le
    rw [add_div, ← pow2_sub, ← pow2_sub, ← pow2_add, hmain]
    have s1 := small (-15-128) (by norm_num)
    have s2 := small (-32-128) (by norm_num)
    have s3 := small (-512-32) (by norm_num)
    have s4 := small (-18 + -138.7) (by norm_num)
    dsimp [base, unit] at *
    linarith only [s1,s2,s3,s4]
  have first : 2 * (pow2 (-32/200) * (base*e) ^ (0.995:ℝ))
      < pow2 (-131) * (1023/1024) := by
    have hz := pow2_pos (-32/200)
    have hp := Real.rpow_pos_of_pos (mul_pos basepos he) (0.995:ℝ)
    apply (Real.log_lt_log_iff (mul_pos (by norm_num) (mul_pos hz hp))
      (mul_pos (pow2_pos _) (by norm_num))).mp
    rw [Real.log_mul (by norm_num) (mul_pos hz hp).ne', Real.log_mul hz.ne' hp.ne',
      Real.log_rpow (mul_pos basepos he), Real.log_mul basepos.ne' he.ne',
      Real.log_mul (pow2_pos _).ne' (by norm_num : (1023/1024:ℝ) ≠ 0)]
    dsimp [base,e]
    rw [Real.log_mul (pow2_pos _).ne' (by norm_num), Real.log_exp]
    simp only [log_pow2]
    have hupper := Real.log_le_sub_one_of_pos (x := (1:ℝ)+1/128) (by norm_num)
    have hlower := Real.one_sub_inv_le_log_of_pos (x := (1023:ℝ)/1024) (by norm_num)
    norm_num1 at hupper hlower ⊢
    linarith only [hupper, hlower, Real.log_two_gt_d9]
  have y1 : pow2 (-32) * pow2 (-138.7) ≤ pow2 (-143) := by
    rw [← pow2_add]; apply pow2_mono; norm_num
  have y2 : pow2 (-18) / pow2 128 ≤ pow2 (-143) := by
    rw [← pow2_sub]; apply pow2_mono; norm_num
  have y3 : pow2 (-143) ≤ pow2 (-131) / 4096 := by
    have h12 : pow2 12 = 4096 := by
      change (2:ℝ) ^ ((12:ℕ):ℝ) = 4096; rw [Real.rpow_natCast]; norm_num
    rw [← h12, ← pow2_sub]; apply pow2_mono; norm_num
  have hi' := mul_le_mul_of_nonneg_left (Real.rpow_le_rpow innerpos hi (by norm_num : (0:ℝ) ≤ 0.995))
    (pow2_pos (-32/200)).le
  change 2 * (_ + tail640) < pow2 (-131)
  unfold tail640
  linarith only [first, hi', y1, y2, y3]

/-- The worst case of the retained time factor under the gate lower bound. -/
theorem gate_time_factor {t : ℝ} (ht : (2:ℝ)^(32:ℕ) ≤ t) :
    t ^ (-1/200:ℝ) ≤ (2:ℝ) ^ (-32/200:ℝ) := by
  have h := Real.rpow_le_rpow_of_nonpos (by positivity : (0:ℝ) < 2^(32:ℕ)) ht
    (by norm_num : (-1/200:ℝ) ≤ 0)
  rw [← Real.rpow_natCast, ← Real.rpow_mul (by norm_num : (0:ℝ) ≤ 2)] at h
  convert h using 2
  norm_num

/-- Dividing the first powered term in Equation (3) by the running time t
leaves the factor t^(-1/α). This identity requires t>0 and base≥0. -/
theorem normalize_time (x t a : ℝ) (hx : 0 ≤ x) (ht : 0 < t) :
    x ^ (1 - 1/a) / t = (x/t) ^ (1 - 1/a) * t ^ (-1/a) := by
  rw [Real.div_rpow hx ht.le]
  have hfac : t ^ (1 - 1/a) = t * t ^ (-1/a) := by
    rw [show 1 - (1:ℝ)/a = 1 + (-1/a) by ring, Real.rpow_add ht, Real.rpow_one]
  rw [hfac]
  field_simp [ht.ne', (Real.rpow_pos_of_pos ht (-1/a)).ne']

end
end Frodo.Security.CheckedNumerics

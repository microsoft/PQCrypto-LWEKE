import SecurityProofs.Classical.Figure5.GaussianAtoms
import SecurityProofs.Classical.Figure5.CoeffRecovery

/-! Table 3's one-coordinate Rényi divergence bounds, with the same signed
source law, rounded Gaussian, and orders as the Figure 5 game. -/
namespace Frodo.Security.Figure5GaussianDivergence

open Frodo.KEM (Profile)
open SamplerLaw (Index)
open Figure5GaussianAtoms (zAt lower)
open NoiseOWGaussian AdaptiveNoise

/-- α − 1 at each of the paper's three orders. -/
def power (p : Profile) : ℕ :=
  match p.level with | .l640 => 199 | .l976 => 499 | .l1344 => 999

/-- Upper divergence values in Table 3, with natural logarithms. -/
def ceiling (p : Profile) : ℚ :=
  match p.level with | .l640 => 0.0000324 | .l976 => 0.0000140 | .l1344 => 0.0000264

private def prob (p : Profile) (i : Index p) : ℚ :=
  ((Spreadness.weights (SamplerLaw.level p)).get i:ℚ)/65536

/-- The ceilings of the individual moment terms in units of 2⁻⁶⁴. -/
private def momentWords : Frodo.KEM.Level → List ℕ
  | .l640 => [2606508000178462508, 2445447342429048212, 2017395821969392178, 1500893532367181037, 943325301556901662, 552211685846471391, 274463055830184158, 135228326073658136, 71104961537185339, 17699460119830976, 21953036074504403, 166262, 19200984206]
  | .l976 => [3101957513551551654, 2961314008297328937, 2237948328360275044, 1398538161311460852, 700433240214812651, 247141962487675348, 157556193307982084, 32031546731105683, 226757650880430, 1644263058201429, 3401859730]
  | .l1344 => [5279168597527813751, 4064295311323138477, 2006986728258338765, 678831796314923097, 76580180870366828, 3195970039897883, 1]

private def cap (p : Profile) (i : Index p) : ℚ :=
  (((momentWords p.level)[(zAt p i).natAbs]?).getD 0:ℚ)/2^64

set_option maxRecDepth 10000 in
set_option maxHeartbeats 0 in
private theorem checked_terms (p : Profile) : ∀ i : Index p,
    prob p i * (prob p i / lower p (zAt p i))^(power p) ≤ cap p i := by
  suffices H : ∀ l : Frodo.KEM.Level, let q : Profile := ⟨l,.standard,.aes⟩
      ∀ i : Index q, prob q i * (prob q i / lower q (zAt q i))^(power q) ≤ cap q i from H p.level
  intro l; cases l <;> decide +kernel

private def exp3 (x : ℚ) : ℚ := 1 + x + x^2/2 + x^3/6

private theorem checked_sum (p : Profile) :
    ∑ i : Index p, cap p i ≤ exp3 ((power p:ℚ) * ceiling p) := by
  suffices H : ∀ l : Frodo.KEM.Level, let q : Profile := ⟨l,.standard,.aes⟩
      ∑ i : Index q, cap q i ≤ exp3 ((power q:ℚ) * ceiling q) from H p.level
  intro l; cases l <;> decide +kernel

private theorem exp3_le (x : ℚ) (hx : 0 ≤ x) : (exp3 x:ℝ) ≤ Real.exp (x:ℝ) := by
  have upper := Real.sum_le_exp_of_nonneg (show 0 ≤ (x:ℝ) by exact_mod_cast hx) 4
  norm_num [Finset.sum_range_succ, Nat.factorial, exp3] at upper ⊢
  linarith

private theorem z_inj (p : Profile) : Function.Injective (zAt p) := by
  intro i j e
  unfold zAt SamplerLaw.signed at e
  exact Fin.ext (by omega)

private theorem source_atom (p : Profile) (i : Index p) :
    mass (signedLaw p) (zAt p i) = (prob p i:ℝ) := by
  change FailureIntegral.mass (FailureIntegral.noise _) _ = _
  rw [FailureIntegral.noise_atom]
  simp only [← show zAt p = SamplerLaw.signed (SamplerLaw.level p) from rfl, (z_inj p).eq_iff]
  simp [prob]

private theorem real_term (p : Profile) (i : Index p) :
    let q := mass (law (scale p)) (zAt p i)
    let a := mass (signedLaw p) (zAt p i)
    q*(a/q)^(order p) ≤ (cap p i:ℝ) := by
  let q := mass (law (scale p)) (zAt p i)
  let L : ℝ := lower p (zAt p i)
  let a : ℝ := prob p i
  have hp : 0 ≤ a := by dsimp [a,prob]; push_cast; positivity
  have hL : 0 < L := by dsimp only [L]; exact_mod_cast Figure5GaussianAtoms.lower_pos p i
  have hq : 0 < q := mass_pos _ (scale_pos p) _
  have lq : L ≤ q := Figure5GaussianAtoms.lower_le p i
  have hm : order p = ((power p+1:ℕ):ℝ) := by rcases p with ⟨l,v,g⟩; cases l <;> norm_num [order,power]
  have cert : a*(a/L)^(power p) ≤ (cap p i:ℝ) := by dsimp only [a,L]; exact_mod_cast checked_terms p i
  dsimp only
  rw [source_atom, hm, Real.rpow_natCast]
  change q*(a/q)^(power p+1) ≤ _
  calc
    _ = a*(a/q)^(power p) := by rw [pow_succ']; field_simp
    _ ≤ a*(a/L)^(power p) := mul_le_mul_of_nonneg_left (pow_le_pow_left₀
      (div_nonneg hp hq.le) (div_le_div_of_nonneg_left hp hL lq) _) hp
    _ ≤ _ := cert

/-- The change of measure in the classical reduction uses precisely this
countable-alphabet divergence. Each of the three ceilings is checked in Lean. -/
theorem divergence_le (p : Profile) :
    Renyi.fullDivergence (mass (signedLaw p)) (mass (law (scale p))) (order p) ≤ (ceiling p:ℝ) := by
  have ceiling_pos : 0 ≤ ceiling p := by rcases p with ⟨l,v,g⟩; cases l <;> norm_num [ceiling]
  have hpow : order p - 1 = (power p:ℝ) := by rcases p with ⟨l,v,g⟩; cases l <;> norm_num [order,power]
  have hm := moment_finite p (law (scale p)) (order p) (order_gt_one p)
  rw [Finset.sum_image (fun i _ j _ e => z_inj p e)] at hm
  let M := Renyi.fullMoment (mass (signedLaw p)) (mass (law (scale p))) (order p)
  have hM : M ≤ Real.exp ((ceiling p:ℝ)*(order p-1)) := by
    change Renyi.fullMoment _ _ _ ≤ _
    rw [hm]
    calc
      _ ≤ ∑ i : Index p, (cap p i:ℝ) := Finset.sum_le_sum (fun i _ => real_term p i)
      _ ≤ (exp3 ((power p:ℚ)*ceiling p):ℝ) := by exact_mod_cast checked_sum p
      _ ≤ Real.exp ((ceiling p:ℝ)*(order p-1)) := by
        simpa [hpow,mul_comm] using exp3_le ((power p:ℚ)*ceiling p) (mul_nonneg (by positivity) ceiling_pos)
  unfold Renyi.fullDivergence
  change Real.log M / (order p-1) ≤ _
  apply (div_le_iff₀ (sub_pos.mpr (order_gt_one p))).mpr
  by_cases hp : 0 < M
  · exact (Real.log_le_iff_le_exp hp).mpr hM
  · have nonneg : 0 ≤ M := by
      change 0 ≤ Renyi.fullMoment _ _ _
      rw [hm]
      exact Finset.sum_nonneg fun i _ => mul_nonneg ENNReal.toReal_nonneg (Real.rpow_nonneg
        (div_nonneg ENNReal.toReal_nonneg ENNReal.toReal_nonneg) _)
    rw [le_antisymm (le_of_not_gt hp) nonneg,Real.log_zero]
    exact mul_nonneg (by exact_mod_cast ceiling_pos) (sub_nonneg.mpr (order_gt_one p).le)

/-- Insert the displayed Table 3 constant directly into the Figure 5
change-of-law term at any nonnegative success probability. -/
theorem transfer_le_printed (p : Profile) (k e : ℕ) (x : ℝ) (hx : 0 ≤ x) :
    Figure5CoeffRecovery.transfer p k e x ≤
      (x * Real.exp (((k*(16*p.n) + e*(16*p.n+64) : ℕ) : ℝ)*(ceiling p:ℝ)))^(1-1/order p) := by
  have h := order_gt_one p
  apply Real.rpow_le_rpow (mul_nonneg hx (Real.exp_pos _).le)
  · exact mul_le_mul_of_nonneg_left (Real.exp_le_exp.mpr
      (mul_le_mul_of_nonneg_left (divergence_le p) (by positivity))) hx
  · exact sub_nonneg.mpr ((div_le_one (lt_trans zero_lt_one h)).mpr h.le)


end Frodo.Security.Figure5GaussianDivergence

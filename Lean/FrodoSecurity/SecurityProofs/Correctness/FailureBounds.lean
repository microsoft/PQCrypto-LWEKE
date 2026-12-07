import SecurityProofs.Correctness.FailureSeedLaw
import SecurityProofs.Correctness.FailureDecimal

/-! Concrete honest-exchange failure bounds for independent Table 3 noise.
A packed integer represents a pointwise lower bound on the integer noise law
throughout the central decoding interval. -/
namespace Frodo.Security.FailureBounds
open FailureLaw FailureIntegral FailurePacked PackedConvolution Spreadness
open scoped BigOperators
noncomputable section
set_option exponentiation.threshold 1024

private def Represents (r v : ℕ) (p : PMF ℤ) : Prop :=
  ∃ a : ℕ → ℕ, v = pack base (2*r) a ∧ ∀ i < 2*r, (a i : ℝ)/scale ≤ mass p ((i:ℤ)-r)

private theorem scale_pos : (0:ℝ) < scale := by norm_num [scale, precision]

private theorem weight_sum (r : ℕ) (a : ℕ → ℕ) (p : PMF ℤ)
    (hb : ∀ i < 2*r, (a i : ℝ)/scale ≤ mass p ((i:ℤ)-r)) :
    ∑ i ∈ Finset.range (2*r), a i ≤ scale := by
  have h := (Finset.sum_le_sum fun i hi => hb i (Finset.mem_range.mp hi)).trans (sum_range_mass p r)
  rw [← Finset.sum_div, div_le_one scale_pos] at h
  exact_mod_cast h

private theorem Represents.add {r v w : ℕ} {p q : PMF ℤ}
    (hv : Represents r v p) (hw : Represents r w q) :
    Represents r (clippedProduct r (mask (2*r)) v w) (addLaw p q) := by
  obtain ⟨a,rfl,ha⟩ := hv
  obtain ⟨c,rfl,hc⟩ := hw
  refine ⟨_, clipped_pack r a c (weight_sum r a p ha) (weight_sum r c q hc), ?_⟩
  intro j _
  apply (FailureCertificate.round_down scale _ (by decide)).trans
  rw [conv_row, Nat.cast_sum, Finset.sum_div]
  apply le_trans _ (mass_add_range p q r j)
  apply Finset.sum_le_sum
  intro i hi
  by_cases h : i ≤ j+r ∧ j+r-i < 2*r
  · rw [if_pos h, Nat.cast_mul, ← div_mul_div_comm]
    have eq : ((j+r-i : ℕ):ℤ)-r = (j:ℤ)-i := by omega
    rw [← eq]
    exact mul_le_mul (ha i (Finset.mem_range.mp hi)) (hc _ h.2) (by positivity) ENNReal.toReal_nonneg
  · simp only [if_neg h, Nat.cast_zero, zero_div]
    exact mul_nonneg ENNReal.toReal_nonneg ENNReal.toReal_nonneg

private theorem add_pure_zero (p : PMF ℤ) : addLaw p (PMF.pure 0) = p := by
  simp [addLaw, mix, PMF.pure_map, PMF.bind_pure]

private theorem power_rep (r : ℕ) (p u : PMF ℤ) (fuel e m n A G : ℕ)
    (bounded : e < 2^fuel) (hA : Represents r A (addLaw u (sumProducts p m)))
    (hG : Represents r G (sumProducts p n)) :
    Represents r (power (clippedProduct r (mask (2*r))) fuel e A G)
      (addLaw u (sumProducts p (m+e*n))) := by
  induction fuel generalizing e m n A G with
  | zero =>
    have : e = 0 := by simpa using bounded
    subst e
    simpa only [power, zero_mul, add_zero] using hA
  | succ f ih =>
    by_cases hz : e = 0
    · subst e; simpa [power] using hA
    have hb : e/2 < 2^f := by rw [pow_succ] at bounded; omega
    have hg := hG.add hG
    rw [← split_products] at hg
    rw [power, if_neg hz]
    by_cases hodd : e%2 = 1
    · rw [if_pos hodd]
      have ha := hA.add hG
      rw [add_assoc_law, ← split_products] at ha
      have he : m + e*n = (m+n) + (e/2)*(n+n) := by
        conv_lhs => rw [show e = e/2*2+1 by omega]
        ring
      rw [he]
      exact ih _ _ _ _ _ hb ha hg
    · rw [if_neg hodd]
      have he : m + e*n = m + (e/2)*(n+n) := by
        conv_lhs => rw [show e = e/2*2 by omega]
        ring
      rw [he]
      exact ih _ _ _ _ _ hb hA hg

theorem integral_good (l : Level) :
    ((goodNumerator l (radius l) (dimension l) : ℕ) : ℝ)/scale ≤ ∑ z ∈ goodSet l, mass (total l) z := by
  let r := radius l
  let p := noise l
  have ha : Represents r (seedValue l r) (addLaw p (sumProducts p 0)) := by
    rw [sumProducts, add_pure_zero]
    exact FailureSeedLaw.seed_rep l
  have hg : Represents r (productValue l r) (sumProducts p 1) := by
    rw [sumProducts, sumProducts, add_pure_zero]
    exact FailureSeedLaw.product_rep l
  have bound : 2 * dimension l < 2^12 := by cases l <;> decide +kernel
  have hm := power_rep r p p 12 (2*dimension l) 0 1 _ _ bound ha hg
  simp only [zero_add, mul_one] at hm
  obtain ⟨a, hv, lower⟩ := hm
  have haS := weight_sum _ a _ lower
  have hs : ∑ i ∈ Finset.range (2*r), a i < base-1 :=
    lt_of_le_of_lt haS (by decide +kernel : scale < base-1)
  change (((power (clippedProduct r (mask (2*r))) 12 (2*dimension l)
    (seedValue l r) (productValue l r) % (base-1) : ℕ) : ℝ) / scale) ≤ _
  rw [hv, mod_pack base (2*r) a hs, Nat.cast_sum, Finset.sum_div, ← sum_range_eq_good]
  exact Finset.sum_le_sum (fun i hi => lower i (Finset.mem_range.mp hi))

/-- Target exponents in tenths of a bit, Table 4. -/
def failureTenths : Level → ℕ
  | .l640 => 1387
  | .l976 => 1996
  | .l1344 => 2525

theorem checked_targets (l : Level) : passes l (radius l) (dimension l) (failureTenths l) = true := by
  cases l
  · exact computed640
  · exact computed976
  · exact computed1344

/-- For every message matrix, the probability of an honest decoding failure under
independent Table 3 errors is bounded by the reported value for the parameter set.
All arithmetic in the three concrete certificates is evaluated by the Lean kernel. -/
theorem honest_failure_strict (l : Level) (msg : Fin 8 → Fin 8 → ℤ) :
    (honestFailure l msg).toReal < (2:ℝ)^(-(failureTenths l : ℝ)/10) :=
  (honest_bound l msg _ (integral_good l)).trans_lt
    (pass_implies_strict l (radius l) (dimension l) (failureTenths l) (checked_targets l))

theorem honest_failure (l : Level) (msg : Fin 8 → Fin 8 → ℤ) :
    (honestFailure l msg).toReal ≤ (2:ℝ)^(-(failureTenths l : ℝ)/10) :=
  (honest_failure_strict l msg).le

/-- The IETF profile selects the corresponding Table 3 noise law and dimension. -/
theorem every_profile_strict (p : Frodo.KEM.Profile) (msg : Fin 8 → Fin 8 → ℤ) :
    (honestFailure (SamplerLaw.level p) msg).toReal <
      (2:ℝ)^(-(failureTenths (SamplerLaw.level p) : ℝ)/10) := honest_failure_strict _ _

theorem every_profile (p : Frodo.KEM.Profile) (msg : Fin 8 → Fin 8 → ℤ) :
    (honestFailure (SamplerLaw.level p) msg).toReal ≤
      (2:ℝ)^(-(failureTenths (SamplerLaw.level p) : ℝ)/10) := (every_profile_strict p msg).le

end
end Frodo.Security.FailureBounds

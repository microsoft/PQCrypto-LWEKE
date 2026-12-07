import SecurityProofs.PKE.Theorem3
import Mathlib.Probability.ProbabilityMassFunction.Constructions

/-! Exact rejection sampling at a finite public input. A rejected input uses
an independent fallback distribution, while the accepted mass has the target law. -/
namespace Frodo.Security.Figure5GateLaw
open scoped Classical ENNReal
noncomputable section
variable {S X : Type}

/-- At a point of zero covering mass the gate returns false. -/
def gate (U ν : PMF S) (ρ : ℝ≥0∞) (dom : ∀ a, ρ * ν a ≤ U a) (a : S) : PMF Bool :=
  PMF.bernoulliENNReal (ρ * ν a / U a) (by
    by_cases zero : U a = 0
    · have hn : ρ * ν a = 0 := nonpos_iff_eq_zero.mp (zero ▸ dom a)
      simp [zero,hn]
    · exact (ENNReal.div_le_iff zero (U.apply_ne_top a)).mpr (by simpa only [one_mul] using dom a))

theorem pass_mass (U ν : PMF S) (ρ : ℝ≥0∞) (dom : ∀ a, ρ * ν a ≤ U a) (a : S) :
    U a * gate U ν ρ dom a true = ρ * ν a := by
  change U a * (ρ * ν a / U a) = ρ * ν a
  apply ENNReal.mul_div_cancel'
  · intro zero
    exact nonpos_iff_eq_zero.mp (zero ▸ dom a)
  · exact fun eqn => (U.apply_ne_top a eqn).elim

def gated (U ν : PMF S) (ρ : ℝ≥0∞) (dom : ∀ a, ρ * ν a ≤ U a) (f : S → PMF X) (reject : PMF X) : PMF X :=
  U.bind fun a => (gate U ν ρ dom a).bind fun pass => if pass then f a else reject

private theorem total {A : Type} [Fintype A] (P : PMF A) : ∑ a, P a = 1 := by
  simpa only [tsum_fintype] using P.tsum_coe

/-- A sampler with the correct accepted joint mass implements the same
Boolean gate at each point in the support of the covering law. -/
theorem eq_gate_of_mass (U ν : PMF S) (ρ : ℝ≥0∞) (dom : ∀ a, ρ * ν a ≤ U a) (a : S)
    (B : PMF Bool) (hU : U a ≠ 0) (hm : U a * B true = ρ * ν a) : B = gate U ν ρ dom a := by
  have yes := (ENNReal.mul_right_inj hU (U.apply_ne_top a)).mp (hm.trans (pass_mass U ν ρ dom a).symm)
  have no (P : PMF Bool) : P false = 1-P true := by
    apply (ENNReal.sub_eq_of_eq_add (P.apply_ne_top true) _).symm
    rw [← total P, Fintype.sum_bool, add_comm]
  ext b
  cases b with
  | false => rw [no B,no (gate U ν ρ dom a),yes]
  | true => exact yes

variable [Fintype S]

private theorem reject_mass (U ν : PMF S) (ρ : ℝ≥0∞) (hρ : ρ ≤ 1) (dom : ∀ a, ρ * ν a ≤ U a) :
    (∑ a, U a * gate U ν ρ dom a false) = 1-ρ := by
  have accepted : (∑ a, U a * gate U ν ρ dom a true) = ρ := by
    simp only [pass_mass,← Finset.mul_sum,total,mul_one]
  apply (ENNReal.sub_eq_of_eq_add (hρ.trans_lt ENNReal.one_lt_top).ne ?_).symm
  conv_rhs => rhs; rw [← accepted]
  rw [← Finset.sum_add_distrib,← total U]
  apply Finset.sum_congr rfl
  intro a _
  rw [← mul_add,add_comm,← Fintype.sum_bool, total,mul_one]

private theorem coin_bind (B : PMF Bool) (pass fail : PMF X) (x : X) :
    ((B.bind fun b => if b then pass else fail) x) = B true * pass x + B false * fail x := by
  rw [PMF.bind_apply,tsum_fintype,Fintype.sum_bool]
  rfl

/-- At every output, the accepted mass is exactly ρ times its target mass.
The term for rejection includes its full output distribution. -/
theorem gated_mass (U ν : PMF S) (ρ : ℝ≥0∞) (hρ : ρ ≤ 1) (dom : ∀ a, ρ * ν a ≤ U a)
    (f : S → PMF X) (reject : PMF X) (x : X) :
    gated U ν ρ dom f reject x = ρ * (ν.bind f) x + (1-ρ) * reject x := by
  simp only [gated,PMF.bind_apply,tsum_fintype,Fintype.sum_bool,if_true,Bool.false_eq_true,if_false,
    mul_add,Finset.sum_add_distrib,← mul_assoc,pass_mass]
  simp only [mul_assoc ρ,← Finset.mul_sum,← Finset.sum_mul,reject_mass U ν ρ hρ dom]

theorem gate_law (U ν : PMF S) (ρ : ℝ≥0∞) (hρ : ρ ≤ 1) (dom : ∀ a, ρ * ν a ≤ U a)
    (f : S → PMF X) (reject : PMF X) :
    gated U ν ρ dom f reject = (PMF.bernoulliENNReal ρ hρ).bind fun b => if b then ν.bind f else reject := by
  ext x
  rw [gated_mass U ν ρ hρ,coin_bind]
  rfl

theorem gate_advantage (U ν : PMF S) (ρ : ℝ≥0∞) (hρ : ρ ≤ 1) (dom : ∀ a, ρ * ν a ≤ U a) (f : S → PMF Bool) :
    2*|Hybrid.win (ν.bind f)-1/2| * ρ.toReal = 2*|Hybrid.win (gated U ν ρ dom f PKE.coin)-1/2| := by
  have fin : ρ ≠ ⊤ := (hρ.trans_lt ENNReal.one_lt_top).ne
  have cf : 1-ρ ≠ ⊤ := (lt_of_le_of_lt tsub_le_self ENNReal.one_lt_top).ne
  have fair : Hybrid.win PKE.coin = 1/2 := by simp [PKE.coin,Hybrid.win,PMF.uniformOfFintype_apply]
  have mass : Hybrid.win (gated U ν ρ dom f PKE.coin) =
      ρ.toReal * Hybrid.win (ν.bind f) + (1-ρ.toReal) * Hybrid.win PKE.coin := by
    unfold Hybrid.win
    rw [gated_mass U ν ρ hρ,ENNReal.toReal_add (ENNReal.mul_ne_top fin ((ν.bind f).apply_ne_top true))
      (ENNReal.mul_ne_top cf (PKE.coin.apply_ne_top true))]
    simp only [ENNReal.toReal_mul,ENNReal.toReal_sub_of_le hρ ENNReal.one_ne_top,ENNReal.toReal_one]
  rw [mass,fair]
  have center (z : ℝ) : ρ.toReal*z+(1-ρ.toReal)*(1/2)-1/2 = (z-1/2)*ρ.toReal := by ring
  rw [center,abs_mul,abs_of_nonneg ENNReal.toReal_nonneg,mul_assoc]

end
end Frodo.Security.Figure5GateLaw

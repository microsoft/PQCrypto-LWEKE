import SecurityProofs.AppendixC.UCandidateSelectRisk
import Mathlib.Analysis.Convex.Jensen
import Mathlib.Analysis.Convex.Mul

/-! Conditional on the shared oracle table, users have independent keys.
Apply convexity first over one key and then over the shared table to bound
the probability of any failed challenge across the entire batch. -/
namespace Frodo.Security.GHS.Survival
open OracleComp STEventTrace UCCAAverage DeferredSampling
open scoped Classical ENNReal
noncomputable section

theorem expect_bind [Fintype X] [Fintype Y] (d : ProbComp X)
    (k : X → ProbComp Y) (f : Y → ℝ) :
    expect (d >>= k) f = expect d (fun x => expect (k x) f) := by
  simp only [expect, bind_mass, Finset.sum_mul, Finset.mul_sum, mul_assoc]
  rw [Finset.sum_comm]

theorem expect_pure [Fintype X] (x : X) (f : X → ℝ) :
    expect (pure x) f = f x := by
  simp [expect, probOutput_pure, apply_ite ENNReal.toReal, ite_mul]

private theorem expect_compl [Fintype X] (d : ProbComp X) (hd : probFailure d = 0)
    (f : X → ℝ) : expect d (fun x => 1 - f x) = 1 - expect d f := by
  conv_rhs => lhs; rw [← expect_const d hd 1]
  simp only [expect, mul_sub, Finset.sum_sub_distrib]

private theorem pow_expect [Fintype X] (d : ProbComp X) (hd : probFailure d = 0)
    (f : X → ℝ) (hf : ∀ x, 0 ≤ f x) (n : ℕ) :
    (expect d f) ^ n ≤ expect d (fun x => f x ^ n) := by
  have mass : ∑ x, (probOutput d x).toReal = 1 := by
    simpa only [expect, mul_one] using expect_const d hd 1
  simpa only [expect, smul_eq_mul] using (convexOn_pow (𝕜:=ℝ) n).map_sum_le
    (p:=f) (fun _ _ => ENNReal.toReal_nonneg) mass (fun x _ => hf x)

private theorem pow_mean [Fintype X] [Nonempty X] (f : X → ℝ) (hf : ∀ x, 0 ≤ f x)
    (n : ℕ) : mean f ^ n ≤ mean (fun x => f x ^ n) := by
  have mass : ∑ _x : X, (Fintype.card X : ℝ)⁻¹ = 1 := by
    simpa only [mean, Finset.sum_div, one_div] using mean_const (X:=X) 1
  simpa only [mean, div_eq_inv_mul, smul_eq_mul, Finset.mul_sum] using
    (convexOn_pow (𝕜:=ℝ) n).map_sum_le (p:=f) (fun _ _ => by positivity) mass (fun x _ => hf x)

variable {PK SK Y : Type} [Fintype PK] [Fintype SK] [Fintype Y] [Nonempty Y]

private theorem product (d : ProbComp (PK × SK)) (f : PK × SK → ℝ) (u : ℕ) :
    expect (keys d u) (fun ks => ∏ j, f (ks j)) = (expect d f)^u := by
  induction u with
  | zero => simp only [keys, expect_pure, Fin.prod_univ_zero, pow_zero]
  | succ u ih =>
    simp only [keys, expect_bind, expect_pure, Fin.prod_univ_succ, Fin.cases_zero, Fin.cases_succ]
    have factor (x : PK × SK) :
        expect (keys d u) (fun ks => f x * ∏ j, f (ks j)) =
          f x * expect (keys d u) (fun ks => ∏ j, f (ks j)) := by
      unfold expect
      rw [Finset.mul_sum]
      exact Finset.sum_congr rfl fun _ _ => mul_left_comm _ _ _
    simp_rw [factor, ih]
    rw [pow_succ']
    simp only [expect, Finset.sum_mul, mul_assoc]

/-- Each user has at most cap independent message-salt slots, conditional
on the keys and one common table. The table itself may couple all users. -/
theorem average (d : ProbComp (PK × SK)) (total : probFailure d = 0)
    (f : Y → PK × SK → ℝ) (hf : ∀ y x, f y x ∈ Set.Icc (0:ℝ) 1) (u cap : ℕ) :
    mean (fun y => expect (keys d u) (fun ks => 1 - ∏ j, (1 - f y (ks j)) ^ cap)) ≤
      1 - (1 - mean (fun y => expect d (f y))) ^ (u * cap) := by
  let g := fun y x => 1 - f y x
  have gx (y x) : 0 ≤ g y x := sub_nonneg.mpr (hf y x).2
  have nonneg (y) : 0 ≤ expect d (g y) :=
    Finset.sum_nonneg fun x _ => mul_nonneg ENNReal.toReal_nonneg (gx y x)
  have avg : mean (fun y => expect d (g y)) = 1 - mean (fun y => expect d (f y)) := by
    simp only [g, expect_compl _ total, ← mean_sub, mean_const]
  rw [← avg]
  simp only [expect_compl _ (UTwoKeys.keys_total d total u), ← mean_sub, mean_const]
  apply sub_le_sub_left
  refine (pow_mean _ nonneg (u * cap)).trans ?_
  apply mean_le
  intro y
  rw [product d (fun x => g y x ^ cap), Nat.mul_comm u cap, pow_mul]
  exact pow_le_pow_left₀ (pow_nonneg (nonneg y) cap) (pow_expect d total (g y) (gx y) cap) u

theorem bernoulli (x : ℝ) (hx : x ≤ 1) (n : ℕ) : 1 - (1-x)^n ≤ (n:ℝ)*x := by
  have h := one_add_mul_le_pow (show (-2:ℝ) ≤ -x by linarith) n
  rw [mul_neg, ← sub_eq_add_neg, ← sub_eq_add_neg] at h
  linarith

end
end Frodo.Security.GHS.Survival

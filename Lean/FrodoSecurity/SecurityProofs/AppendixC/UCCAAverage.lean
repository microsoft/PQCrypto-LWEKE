import SecurityProofs.AppendixC.UAfterChallengeBody
import SecurityProofs.AppendixC.STSecretBound

/-! Finite expectations in the challenge-first proof. All oracle-table, key,
message, and salt laws are the actual laws used by the corresponding games. -/
namespace Frodo.Security.UCCAAverage
open OracleComp Games DeferredSampling
open scoped Classical ENNReal BigOperators
noncomputable section

def expect [Fintype X] (d : ProbComp X) (f : X → ℝ) := ∑ x, (probOutput d x).toReal * f x

theorem bind_mass [Fintype X] (d : ProbComp X) (f : X → ProbComp Y) (y : Y) :
    (probOutput (d >>= f) y).toReal = expect d (fun x => (probOutput (f x) y).toReal) := by
  simp only [expect,probOutput_bind_eq_sum_fintype,ENNReal.toReal_sum (fun _ _ =>
    ENNReal.mul_ne_top probOutput_ne_top probOutput_ne_top),ENNReal.toReal_mul]

theorem uniform_mass [Fintype X] [Nonempty X] (f : X → ProbComp Y) (y : Y) :
    (probOutput (uniform X >>= f) y).toReal = mean (fun x => (probOutput (f x) y).toReal) := by
  letI := STChallenge.finiteSampler X
  exact uniform_then _ _

theorem mean_expect [Fintype X] [Fintype Y] (d : ProbComp X) (f : Y → X → ℝ) :
    mean (fun y => expect d (f y)) = expect d (fun x => mean (fun y => f y x)) := by
  simp only [mean,expect,← Finset.mul_sum,← Finset.sum_div,mul_div_assoc]
  rw [Finset.sum_comm]
  simp only [Finset.sum_div,Finset.mul_sum,mul_div_assoc]

theorem expect_const [Fintype X] (d : ProbComp X) (ok : probFailure d = 0) (z : ℝ) :
    expect d (fun _ => z) = z := by
  have h := congrArg ENNReal.toReal (tsum_probOutput_eq_one _ ok)
  rw [tsum_fintype,ENNReal.toReal_sum (fun _ _ => probOutput_ne_top),ENNReal.toReal_one] at h
  simp [expect,← Finset.sum_mul,h]

/-- Average over G, the key-generation output, and an independent challenge
message and salt. -/
def trial {M S R PK SK : Type} [DecidableEq M] [DecidableEq S] [Fintype PK] [Fintype SK] [Fintype M] [Fintype S] [Fintype R]
    (d : ProbComp (PK × SK)) (f : (M × S → R) → PK × SK → M → S → ℝ) :=
  mean (fun g => expect d (fun k => mean (fun m => mean (fun s => f g k m s))))

variable {M S R PK SK : Type} [DecidableEq M] [DecidableEq S] [Fintype PK] [Fintype SK] [Fintype M] [Fintype S] [Fintype R]
abbrev Kernel (M S R PK SK : Type) := (M × S → R) → PK × SK → M → S → ℝ

theorem trial_le (d : ProbComp (PK × SK)) (f h : Kernel M S R PK SK)
    (le : ∀ g k m s, f g k m s ≤ h g k m s) : trial d f ≤ trial d h := by
  apply mean_le; intro g
  apply Finset.sum_le_sum; intro k _
  apply mul_le_mul_of_nonneg_left _ ENNReal.toReal_nonneg
  exact mean_le _ _ fun m => mean_le _ _ (le g k m)

theorem trial_abs (d : ProbComp (PK × SK)) (f : Kernel M S R PK SK) :
    |trial d f| ≤ trial d (fun g k m s => |f g k m s|) := by
  apply (abs_mean_le _).trans
  apply mean_le; intro g
  apply (Finset.abs_sum_le_sum_abs _ _).trans
  apply Finset.sum_le_sum; intro k _
  rw [abs_mul,abs_of_nonneg ENNReal.toReal_nonneg]
  apply mul_le_mul_of_nonneg_left _ ENNReal.toReal_nonneg
  exact (abs_mean_le _).trans (mean_le _ _ fun m => abs_mean_le _)

theorem mean_add [Fintype X] (f h : X → ℝ) : mean (fun x => f x + h x) = mean f + mean h :=
  DeferredSampling.mean_add_pointwise f h

theorem trial_add (d : ProbComp (PK × SK)) (f h : Kernel M S R PK SK) :
    trial d (fun g k m s => f g k m s + h g k m s) = trial d f + trial d h := by
  simp only [trial,expect,mean_add,mul_add,Finset.sum_add_distrib]

theorem trial_sub (d : ProbComp (PK × SK)) (f h : Kernel M S R PK SK) :
    trial d (fun g k m s => f g k m s - h g k m s) = trial d f - trial d h := by
  simp only [trial,expect,mean,Finset.sum_sub_distrib,sub_div,mul_sub]

theorem trial_const [Nonempty M] [Nonempty S] [Nonempty R] (d : ProbComp (PK × SK))
    (ok : probFailure d = 0) (z : ℝ) :
    trial (M:=M) (S:=S) (R:=R) d (fun _ _ _ _ => z) = z := by
  simp [trial,expect_const _ ok]

end
end Frodo.Security.UCCAAverage

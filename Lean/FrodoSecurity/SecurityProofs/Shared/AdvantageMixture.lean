import SecurityProofs.Shared.ProbCompLaws
import SecurityProofs.AppendixC.UCCAAverage

/-! Normalized distinguishing advantage under a finite random choice of game. -/
namespace Frodo.Security.AdvantageMixture
open OracleComp Games UCCAAverage
open scoped Classical ENNReal BigOperators
noncomputable section
variable {Θ : Type}

theorem total (d : ProbComp Θ) (hd : probFailure d = 0) (g : Θ → ProbComp Bool)
    (legal : ∀ t, probFailure (g t) = 0) : probFailure (d >>= g) = 0 :=
  ProbCompLaws.total_bind d g hd legal

variable [Fintype Θ]

theorem expect_add_const (d : ProbComp Θ) (hd : probFailure d = 0) (f : Θ → ℝ) (b : ℝ) :
    expect d (fun t => f t + b) = expect d f + b := by
  calc
    _ = expect d f + expect d (fun _ => b) := by simp only [expect,mul_add,Finset.sum_add_distrib]
    _ = _ := by rw [expect_const d hd]

/-- A fixed parameter attains at least the expected score of the random choice. -/
theorem exists_ge_expect [Nonempty Θ] (d : ProbComp Θ) (hd : probFailure d = 0) (f : Θ → ℝ) :
    ∃ t, expect d f ≤ f t := by
  obtain ⟨t,_,upper⟩ := Finset.exists_max_image Finset.univ f Finset.univ_nonempty
  refine ⟨t,?_⟩
  calc
    _ ≤ expect d (fun _ => f t) := by
      apply Finset.sum_le_sum; intro i hi
      exact mul_le_mul_of_nonneg_left (upper i hi) ENNReal.toReal_nonneg
    _ = _ := expect_const d hd _

/-- Averaging the normalized advantages bounds the normalized advantage
of the game that first samples a hidden parameter. -/
theorem bound (d : ProbComp Θ) (hd : probFailure d = 0) (g : Θ → ProbComp Bool)
    (legal : ∀ t, probFailure (g t) = 0) :
    indAdvantage (d >>= g) (total d hd g legal) ≤
      expect d (fun t => indAdvantage (g t) (legal t)) := by
  let gap := fun t => (probOutput (g t) true).toReal - 1 / 2
  have h : expect d gap = (probOutput (d >>= g) true).toReal - 1 / 2 := by
    rw [bind_mass]
    simpa only [gap,sub_eq_add_neg] using
      (expect_add_const d hd (fun t => (probOutput (g t) true).toReal) (-(1/2)))
  simp only [Games.indAdvantage_eq]
  rw [←h]
  calc
    _ ≤ 2 * (∑ t, |(probOutput d t).toReal * gap t|) :=
      mul_le_mul_of_nonneg_left (Finset.abs_sum_le_sum_abs _ _) (by norm_num)
    _ = _ := by
      simp only [expect,Finset.mul_sum,abs_mul,abs_of_nonneg ENNReal.toReal_nonneg,gap]
      apply Finset.sum_congr rfl; intro t _; ring

end
end Frodo.Security.AdvantageMixture

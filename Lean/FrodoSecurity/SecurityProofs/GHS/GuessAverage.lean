import SecurityProofs.GHS.Correctness
import SecurityProofs.GHS.FailureRate
import SecurityProofs.AppendixC.UCCAAverage

/-! For a single fixed message and salt, an independently sampled G table
and key have at least the base scheme's worst-message correctness. -/
namespace Frodo.Security.GHS.Theorem8
open OracleComp DeferredSampling UCCAAverage
open scoped Classical ENNReal
noncomputable section

variable {PK SK C M S R : Type}
  [Fintype PK] [Fintype SK] [Fintype M] [Fintype S] [Fintype R]
  [DecidableEq PK] [DecidableEq M] [DecidableEq S] [DecidableEq C]
  [Nonempty S] [Nonempty R]

private theorem error_real (P : STU.Base PK SK C M R) (k : PK × SK) (m : M) (s : S) :
    mean (fun G : (PK × M) × S → R =>
      if STU.checked P (fun x t => G ((k.1,x),t)) k.1 k.2
          (P.enc k.1 m (G ((k.1,m),s)),s) = some m then (0:ℝ) else 1) =
      (AdaptivePCO.loss P (PMF.uniformOfFintype R) k m).toReal := by
  rw [← Theorem7.error_eq P s k m]
  exact mean_failure (fun G : (PK × M) × S → R =>
    STU.checked P (fun x t => G ((k.1,x),t)) k.1 k.2
      (P.enc k.1 m (G ((k.1,m),s)),s) = some m)

theorem correct_average (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (m : M) (s : S) :
    1 - (STSecret.oneKeyFailure P total).toReal ≤
      mean (fun G : (PK × M) × S → R => expect P.keygen fun k =>
        if STU.checked P (fun x t => G ((k.1,x),t)) k.1 k.2
          (P.enc k.1 m (G ((k.1,m),s)),s) = some m then (1:ℝ) else 0) := by
  let w := CorrectnessBudget.worstMessage (AdaptivePCO.loss P (PMF.uniformOfFintype R))
  have fin (k : PK × SK) : w k ≠ ⊤ := worstMessage_ne_top P k
  rw [sub_le_iff_le_add, mean_expect]
  unfold STSecret.oneKeyFailure CorrectnessBudget.mean
  rw [ENNReal.toReal_sum (fun k _ => ENNReal.mul_ne_top (PMF.apply_ne_top _ _) (fin k))]
  refine (expect_const P.keygen total 1).symm.trans_le ?_
  unfold expect
  rw [← Finset.sum_add_distrib]
  apply Finset.sum_le_sum
  intro k _
  rw [ENNReal.toReal_mul]
  change (probOutput P.keygen k).toReal * 1 ≤
    (probOutput P.keygen k).toReal * _ + (probOutput P.keygen k).toReal * (w k).toReal
  rw [← mul_add]
  apply mul_le_mul_of_nonneg_left _ ENNReal.toReal_nonneg
  have loss : (AdaptivePCO.loss P (PMF.uniformOfFintype R) k m).toReal ≤ (w k).toReal :=
    ENNReal.toReal_mono (fin k) (Finset.le_sup (Finset.mem_univ m))
  refine le_trans ?_ (add_le_add_right loss _)
  rw [← error_real P k m s, ← mean_add]
  refine (mean_const (X:= (PK × M) × S → R) 1).symm.trans_le ?_
  apply mean_le
  intro G
  split <;> simp

end
end Frodo.Security.GHS.Theorem8

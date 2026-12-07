import SecurityProofs.AppendixC.STSecretBound
import SecurityProofs.Shared.MixedROM

/-! A fresh honest challenge under Figure 7's one shared G table.
Averaging the checked decoder's error over G recovers the base PKE's
ordinary honest error, bounded by the expected worst conditional message. -/
namespace Frodo.Security.UCCAError
open OracleComp Games DeferredSampling
open scoped ENNReal Classical
set_option linter.unusedSectionVars false
noncomputable section
variable {PK SK C M S R : Type}
  [Fintype PK] [Fintype SK] [DecidableEq C] [DecidableEq M] [DecidableEq S]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [Fintype R] [Nonempty R]

def error (P : STU.Base PK SK C M R) (g : M × S → R) (k : PK × SK) (m : M) (salt : S) : ℝ :=
  if STU.checked P (fun x s => g (x,s)) k.1 k.2 (P.enc k.1 m (g (m,salt)),salt) = some m
    then 0 else 1

private theorem bounded (P : STU.Base PK SK C M R) (k : PK × SK) :
    CorrectnessBudget.worstMessage (AdaptivePCO.loss P (PMF.uniformOfFintype R)) k ≤ 1 := by
  apply Finset.sup_le; intro m _
  unfold AdaptivePCO.loss
  exact (ENNReal.tsum_le_tsum (g:=fun r => PMF.uniformOfFintype R r) (fun r =>
    mul_le_of_le_one_right' (by split <;> simp))).trans_eq (PMF.uniformOfFintype R).tsum_coe

private theorem loss_eq (P : STU.Base PK SK C M R) (k : PK × SK) (m : M) :
    mean (fun r => if P.dec k.2 (P.enc k.1 m r) = some m then (0:ℝ) else 1) =
      (AdaptivePCO.loss P (PMF.uniformOfFintype R) k m).toReal := by
  unfold mean AdaptivePCO.loss
  rw [tsum_fintype,ENNReal.toReal_sum]
  · rw [Finset.sum_div]
    apply Finset.sum_congr rfl; intro r _
    split_ifs <;> simp [PMF.uniformOfFintype_apply,one_div,ENNReal.toReal_inv]
  · intro r _
    split_ifs <;> simp

theorem error_mean (P : STU.Base PK SK C M R) (k : PK × SK) (m : M) (s : S) :
    mean (fun g => error P g k m s) = (AdaptivePCO.loss P (PMF.uniformOfFintype R) k m).toReal := by
  simp only [error,STU.st_correct_iff]
  rw [← loss_eq]
  let f := fun r => if P.dec k.2 (P.enc k.1 m r) = some m then (0:ℝ) else 1
  exact (MixedROM.swap_mean (m,s) (fun _ r => f r)).trans (by simp [f])

private theorem weighted {X Y : Type} [Fintype X] [Fintype Y] (w : Y → ℝ) (v : X → Y → ℝ) :
    mean (fun x => ∑ y, w y * v x y) = ∑ y, w y * mean (fun x => v x y) := by
  unfold mean
  rw [Finset.sum_comm]
  simp only [Finset.sum_div,Finset.mul_sum,mul_div_assoc]

/-- The one-user correctness penalty used by the post-challenge reduction. -/
theorem bound (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0) :
    mean (fun g : M × S → R => ∑ k, (probOutput P.keygen k).toReal *
      mean (fun m : M => mean (fun s : S => error P g k m s))) ≤
      (STSecret.oneKeyFailure P total).toReal := by
  let w := CorrectnessBudget.worstMessage (AdaptivePCO.loss P (PMF.uniformOfFintype R))
  have fin (k : PK × SK) : w k ≠ ⊤ := ne_top_of_le_ne_top ENNReal.one_ne_top (bounded P k)
  rw [weighted]
  unfold STSecret.oneKeyFailure CorrectnessBudget.mean
  rw [ENNReal.toReal_sum (fun k _ => ENNReal.mul_ne_top (PMF.apply_ne_top _ _) (fin k))]
  apply Finset.sum_le_sum; intro k _
  rw [ENNReal.toReal_mul]
  change (probOutput P.keygen k).toReal * _ ≤ (probOutput P.keygen k).toReal * (w k).toReal
  apply mul_le_mul_of_nonneg_left _ ENNReal.toReal_nonneg
  rw [mean_comm (fun g m => mean (fun s => error P g k m s))]
  apply (mean_le _ (fun _ : M => (w k).toReal) _).trans_eq (mean_const _)
  intro m
  rw [mean_comm (fun g s => error P g k m s)]
  simp only [error_mean,mean_const]
  apply ENNReal.toReal_mono (fin k)
  exact Finset.le_sup (Finset.mem_univ m)

end
end Frodo.Security.UCCAError

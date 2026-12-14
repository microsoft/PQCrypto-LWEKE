import SecurityProofs.AppendixC.UCCAError
import SecurityProofs.GHS.BaseIND
import SecurityProofs.GHS.SurvivalAverage

/-! For each honest challenge the plaintext and salt are uniform. Averaging
over the shared coin table gives the mean pre-transform decryption error,
which can be smaller than the per-key worst-message error. -/
namespace Frodo.Security.GHS.Survival
open OracleComp DeferredSampling UCCAAverage
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false

variable {PK SK C M S R : Type}
  [Fintype PK] [Fintype SK] [Fintype M] [Fintype S] [Fintype R]
  [DecidableEq M] [Nonempty M] [Nonempty S] [Nonempty R]

/-- Average over a fresh key, uniform plaintext and uniform encryption coins. -/
def honestError (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0) : ℝ :=
  ∑ k, (STSecret.keyLaw P total k).toReal * mean (fun m =>
    (AdaptivePCO.loss P (PMF.uniformOfFintype R) k m).toReal)

theorem honestError_nonneg (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0) :
    0 ≤ honestError P total := by
  unfold honestError mean
  exact Finset.sum_nonneg fun k _ => mul_nonneg ENNReal.toReal_nonneg
    (div_nonneg (Finset.sum_nonneg fun _ _ => ENNReal.toReal_nonneg) (Nat.cast_nonneg _))

theorem honestError_tagged [DecidableEq PK] (P : STU.Base PK SK C M R)
    (total : probFailure P.keygen = 0) : honestError (tagged P) total = honestError P total := by
  simp only [honestError, loss_tagged]
  rfl

variable [DecidableEq C] [DecidableEq S]

/-- The conditional risk depends only on the addressed key and the table. -/
def riskAt (P : STU.Base PK SK C M R) (g : M × S → R) (k : PK × SK) : ℝ :=
  mean (fun m => mean (fun s => UCCAError.error P g k m s))

theorem riskAt_mem (P : STU.Base PK SK C M R) (g : M × S → R) (k : PK × SK) :
    riskAt P g k ∈ Set.Icc (0:ℝ) 1 := by
  unfold riskAt UCCAError.error
  constructor
  · unfold mean
    exact div_nonneg (Finset.sum_nonneg fun _ _ =>
      div_nonneg (Finset.sum_nonneg fun _ _ => by split <;> norm_num) (Nat.cast_nonneg _))
        (Nat.cast_nonneg _)
  refine (mean_le _ (fun _ : M => (1:ℝ)) ?_).trans_eq (mean_const _)
  intro m
  refine (mean_le _ (fun _ : S => (1:ℝ)) ?_).trans_eq (mean_const _)
  intro s
  split <;> norm_num

theorem riskAt_mean (P : STU.Base PK SK C M R) (k : PK × SK) :
    mean (fun g : M × S → R => riskAt P g k) =
      mean (fun m => (AdaptivePCO.loss P (PMF.uniformOfFintype R) k m).toReal) := by
  unfold riskAt
  rw [mean_comm (fun g m => mean (fun s => UCCAError.error P g k m s))]
  apply congrArg mean
  funext m
  rw [mean_comm (fun g s => UCCAError.error P g k m s)]
  simp only [UCCAError.error_mean, mean_const]

theorem honest_average (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0) :
    mean (fun g : M × S → R => expect P.keygen (riskAt P g)) = honestError P total := by
  rw [mean_expect]
  simp only [riskAt_mean]
  rfl

theorem honestError_le (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0) :
    honestError P total ≤ (STSecret.oneKeyFailure P total).toReal :=
  (honest_average (S:=Unit) P total).symm.trans_le (UCCAError.bound (S:=Unit) P total)

theorem honestError_le_one (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0) :
    honestError P total ≤ 1 := by
  letI := STChallenge.finiteSampler R
  exact (honestError_le P total).trans ((ENNReal.toReal_mono ENNReal.one_ne_top
    (STSecret.oneKeyFailure_le_one P total)).trans_eq ENNReal.toReal_one)

end
end Frodo.Security.GHS.Survival

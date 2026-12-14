import SecurityProofs.GHS.Survival
import SecurityProofs.GHS.HonestError
import SecurityProofs.GHS.KeyLaw

/-! Split the probability of an error anywhere in the full challenge array
according to whether the public keys are distinct. This lets the extractor
and the duplicate-key solver share one correctness charge. -/
namespace Frodo.Security.GHS.Survival
open OracleComp DeferredSampling UCCAAverage Extract UKeySeparation UChallengeGame
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false

variable {PK SK C M S R : Type} {u : ℕ}
  [Fintype PK] [Fintype SK] [Fintype M] [Fintype S] [Fintype R]
  [DecidableEq PK] [DecidableEq C] [DecidableEq M] [DecidableEq S]
  [Nonempty M] [Nonempty S] [Nonempty R]

def batch (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0) (u cap : ℕ) : ℝ :=
  1 - (1 - honestError P total) ^ (u * cap)

theorem batch_le (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0) (u cap : ℕ) :
    batch P total u cap ≤ (u:ℝ)*cap*honestError P total := by
  simpa only [batch, Nat.cast_mul] using
    bernoulli (honestError P total) (honestError_le_one P total) (u * cap)

theorem batch_le_worst (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (u cap : ℕ) :
    batch P total u cap ≤ (u:ℝ)*cap*(STSecret.oneKeyFailure P total).toReal :=
  (batch_le P total u cap).trans (mul_le_mul_of_nonneg_left (honestError_le P total) (by positivity))

def atTable (P : STU.Base PK SK C M R) (g : M × S → PK → R) (ks : Fin u → PK × SK)
    (cap : ℕ) : ℝ :=
  1 - ∏ j, (1 - riskAt (tagged P) g (ks j)) ^ cap

/-- The fallback message does not participate in checked decryption. -/
theorem table_eq (P : STU.Base PK SK C M R) (g : M × S → PK → R) (ks : Fin u → PK × SK)
    (fb : Fin u → M) (cap : ℕ) :
    1 - ∏ j, (1 - UIncorrect.risk (tagged P) (fun m s => g (m,s)) (extend ks fb) j)^cap =
    atTable P g ks cap := by
  unfold atTable
  congr 1
  apply Finset.prod_congr rfl
  intro j _
  have e : UIncorrect.risk (tagged P) (fun m s => g (m,s)) (extend ks fb) j =
      riskAt (tagged P) g (ks j) := by
    simp only [UIncorrect.risk, UIncorrect.valid, sourceCt, extend, riskAt, UCCAError.error]
    apply congrArg mean
    funext m
    apply congrArg mean
    funext s
    congr 1
  rw [e]

private theorem slot (r : Fin u → ℝ) (hr : ∀ j, r j ∈ Set.Icc (0:ℝ) 1)
    (cap : ℕ) (hc : 0 < cap) (j : Fin u) :
    r j ≤ 1 - ∏ i, (1 - r i)^cap := by
  have lo (i) := sub_nonneg.mpr (hr i).2
  have hi (i) := sub_le_self (1:ℝ) (hr i).1
  rw [le_sub_comm, ← Finset.mul_prod_erase _ _ (Finset.mem_univ j)]
  refine (mul_le_of_le_one_right (pow_nonneg (lo j) _) (Finset.prod_le_one₀
    (fun i _ => pow_nonneg (lo i) _) (fun i _ => pow_le_one₀ (lo i) (hi i)))).trans ?_
  simpa only [pow_one] using pow_le_pow_of_le_one (lo j) (hi j) (show 1 ≤ cap from hc)

variable (S)

def risk (P : STU.Base PK SK C M R) (cap : ℕ) (ks : Fin u → PK × SK) : ℝ :=
  mean (fun g : M × S → PK → R => atTable P g ks cap)

theorem risk_dominates (P : STU.Base PK SK C M R) (cap : ℕ) (hc : 0 < cap)
    (ks : Fin u → PK × SK) (j : Fin u) :
    mean (fun m => (AdaptivePCO.loss P (PMF.uniformOfFintype R) (ks j) m).toReal) ≤
      risk S P cap ks := by
  have h := riskAt_mean (S:=S) (tagged P) (ks j)
  simp only [loss_tagged] at h
  rw [← h]
  exact mean_le _ _ fun g => slot _ (fun i => riskAt_mem (tagged P) g (ks i)) cap hc j

def distinct (P : STU.Base PK SK C M R) (u cap : ℕ) : ℝ :=
  expect (STEventTrace.keys P.keygen u) (fun ks =>
    if Function.Injective (pub ks) then risk S P cap ks else 0)

def repeated (P : STU.Base PK SK C M R) (u cap : ℕ) : ℝ :=
  expect (STEventTrace.keys P.keygen u) (fun ks =>
    if Function.Injective (pub ks) then 0 else risk S P cap ks)

theorem disjoint (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0) (u cap : ℕ) :
    distinct S P u cap + repeated S P u cap ≤ batch P total u cap := by
  have h := average (tagged P).keygen total (riskAt (S:=S) (tagged P))
    (riskAt_mem (tagged P)) u cap
  rw [honest_average (tagged P) total, honestError_tagged, mean_expect] at h
  refine le_trans (le_of_eq ?_) h
  change distinct S P u cap + repeated S P u cap =
    expect (STEventTrace.keys P.keygen u) (risk S P cap)
  simp only [distinct, repeated, expect, ← Finset.sum_add_distrib, ← mul_add]
  apply Finset.sum_congr rfl
  intro ks _
  split <;> simp

theorem distinct_le (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0) (u cap : ℕ) :
    distinct S P u cap ≤ batch P total u cap := by
  apply le_trans (le_add_of_nonneg_right ?_) (disjoint S P total u cap)
  apply Finset.sum_nonneg
  intro ks _
  apply mul_nonneg ENNReal.toReal_nonneg
  dsimp only
  split
  · exact le_rfl
  unfold risk mean
  apply div_nonneg _ (by positivity)
  apply Finset.sum_nonneg
  intro g _
  refine sub_nonneg.mpr (Finset.prod_le_one₀ (fun j _ => ?_) (fun j _ => ?_))
  · exact pow_nonneg (sub_nonneg.mpr (riskAt_mem (tagged P) g (ks j)).2) _
  · have h := riskAt_mem (tagged P) g (ks j)
    exact pow_le_one₀ (sub_nonneg.mpr h.2) (sub_le_self _ h.1)

end
end Frodo.Security.GHS.Survival

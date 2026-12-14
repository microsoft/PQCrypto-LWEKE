import SecurityProofs.AppendixC.AdaptivePCO
import SecurityProofs.Shared.DeferredSampling

/-! Worst-message failure for a fixed key list, shared by the classical
and quantum GHS reductions. The expectation over key generation is separate. -/
namespace Frodo.Security.GHS
open CorrectnessBudget
open scoped ENNReal
noncomputable section

/-- Relate the uniform mean of a failure indicator to its probability.
The sample space can be either the coins or the entire oracle table. -/
theorem mean_failure {A : Type} [Fintype A] [Nonempty A] (ok : A → Prop) [DecidablePred ok] :
    DeferredSampling.mean (fun a => if ok a then (0:ℝ) else 1) =
      (∑' a, PMF.uniformOfFintype A a * (if ok a then 0 else 1)).toReal := by
  unfold DeferredSampling.mean
  rw [tsum_fintype, ENNReal.toReal_sum, Finset.sum_div]
  · apply Finset.sum_congr rfl
    intro a _
    split_ifs <;> simp [PMF.uniformOfFintype_apply, one_div, ENNReal.toReal_inv]
  · intro a _
    split_ifs <;> simp

variable {PK SK C M R : Type} {u : ℕ}
  [Fintype M] [DecidableEq M] [Fintype R] [Nonempty R]

theorem worstMessage_le_one (P : STU.Base PK SK C M R) (k : PK × SK) :
    worstMessage (AdaptivePCO.loss P (PMF.uniformOfFintype R)) k ≤ 1 := by
  apply Finset.sup_le
  intro m _
  unfold AdaptivePCO.loss
  exact (tsum_le_tsum (g := fun r => PMF.uniformOfFintype R r) (fun r =>
    mul_le_of_le_one_right' (by split <;> simp))).trans_eq (PMF.uniformOfFintype R).tsum_coe

theorem worstMessage_ne_top (P : STU.Base PK SK C M R) (k : PK × SK) :
    worstMessage (AdaptivePCO.loss P (PMF.uniformOfFintype R)) k ≠ ⊤ :=
  ne_top_of_le_ne_top ENNReal.one_ne_top (worstMessage_le_one P k)

/-- Maximize over users and messages after the keys have been fixed. -/
abbrev setupFailure (P : STU.Base PK SK C M R) (ks : Fin u → PK × SK) : ℝ≥0∞ :=
  Finset.univ.sup fun i => worstMessage (AdaptivePCO.loss P (PMF.uniformOfFintype R)) (ks i)

theorem setupFailure_le_one (P : STU.Base PK SK C M R) (ks : Fin u → PK × SK) :
    setupFailure P ks ≤ 1 :=
  Finset.sup_le fun i _ => worstMessage_le_one P (ks i)

theorem setupFailure_ne_top (P : STU.Base PK SK C M R) (ks : Fin u → PK × SK) :
    setupFailure P ks ≠ ⊤ :=
  ne_top_of_le_ne_top ENNReal.one_ne_top (setupFailure_le_one P ks)

theorem worstMessage_le_setup (P : STU.Base PK SK C M R) (ks : Fin u → PK × SK) (i : Fin u) :
    worstMessage (AdaptivePCO.loss P (PMF.uniformOfFintype R)) (ks i) ≤ setupFailure P ks :=
  Finset.le_sup (f := fun j => worstMessage (AdaptivePCO.loss P (PMF.uniformOfFintype R)) (ks j))
    (Finset.mem_univ i)

theorem loss_le_setup (P : STU.Base PK SK C M R) (ks : Fin u → PK × SK) (i : Fin u) (m : M) :
    AdaptivePCO.loss P (PMF.uniformOfFintype R) (ks i) m ≤ setupFailure P ks :=
  le_trans (Finset.le_sup (Finset.mem_univ m)) (worstMessage_le_setup P ks i)

/-- Convert the independent-key correctness budget once, before choosing
the classical or quantum representation of an expectation. -/
theorem setupFailure_mean [Fintype PK] [Fintype SK] (P : STU.Base PK SK C M R)
    (keygen : PMF (PK × SK)) (u : ℕ) :
    (multiUserFailure keygen (AdaptivePCO.loss P (PMF.uniformOfFintype R)) u).toReal =
      ∑ ks, (sampleKeys keygen u ks).toReal * (setupFailure P ks).toReal := by
  unfold multiUserFailure mean
  rw [ENNReal.toReal_sum (fun ks _ => ENNReal.mul_ne_top
    ((sampleKeys keygen u).apply_ne_top ks) (setupFailure_ne_top P ks))]
  simp only [ENNReal.toReal_mul, setupFailure]

end
end Frodo.Security.GHS

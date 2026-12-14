import SecurityProofs.GHS.FailureRate
import SecurityProofs.GHS.Simultaneous

/-! A single user's decryption error is bounded by the expected
maximum over the independently generated keys of Theorem 8. -/
namespace Frodo.Security.GHS.Theorem8
open OracleComp CorrectnessBudget
open scoped Classical ENNReal
noncomputable section

variable {PK SK C M R : Type} [Fintype PK] [Fintype SK] [Fintype M]
  [DecidableEq M] [Fintype R] [Nonempty R]

private theorem failure_le_one (P : STU.Base PK SK C M R)
    (total : probFailure P.keygen = 0) (u : ℕ) :
    multiUserFailure (STSecret.keyLaw P total)
      (AdaptivePCO.loss P (PMF.uniformOfFintype R)) u ≤ 1 := by
  let p := sampleKeys (STSecret.keyLaw P total) u
  refine le_trans (b := ∑ ks, p ks) ?_ (by simpa only [tsum_fintype] using p.tsum_coe.le)
  apply Finset.sum_le_sum
  intro ks _
  exact mul_le_of_le_one_right' (setupFailure_le_one P ks)

theorem delta_le_one (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (u : ℕ) : delta P total u ≤ 1 :=
  (ENNReal.toReal_mono ENNReal.one_ne_top (failure_le_one P total u)).trans_eq ENNReal.toReal_one

/-- Project onto user zero before taking the maximum. Every key has
the same marginal law, even when the key distribution is nonuniform. -/
theorem delta_one_le (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (u : ℕ) [NeZero u] : (STSecret.oneKeyFailure P total).toReal ≤ delta P total u := by
  apply ENNReal.toReal_mono (ne_top_of_le_ne_top ENNReal.one_ne_top (failure_le_one P total u))
  let p := sampleKeys (STSecret.keyLaw P total) u
  let w := worstMessage (AdaptivePCO.loss P (PMF.uniformOfFintype R))
  calc
    _ = mean (p.map (fun ks => ks 0)) w := by
      rw [sampleKeys_marginal]
      rfl
    _ = mean p (fun ks => w (ks 0)) := by
      simp only [mean, PMF.map_apply, tsum_fintype, Finset.sum_mul]
      rw [Finset.sum_comm]
      apply Finset.sum_congr rfl
      intro ks _
      simp [ite_mul]
    _ ≤ _ := Finset.sum_le_sum fun ks _ =>
      mul_le_mul_right (worstMessage_le_setup P ks 0) (p ks)

end
end Frodo.Security.GHS.Theorem8

import SecurityProofs.GHS.PointCheck
import SecurityProofs.GHS.FailureRate

/-! For injective public-key lists, every addressed G entry affects
at most one user's plaintext checks. Direct reads and plaintext checks
use the maximum error over users and messages. The first overlap
with a challenge address is handled in JointPlay. -/
namespace Frodo.Security.GHS.Theorem7
open Games OracleComp OracleSpec UChallenge CorrectnessBudget USimulation
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {PK SK C M S R : Type} [DecidableEq PK] [DecidableEq C] [DecidableEq M] [DecidableEq S]
variable [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [SelectableType R] [Fintype R] [Nonempty R]

def good (P : STU.Base PK SK C M R) (ks : Fin u → PK × SK) (a : PK × M) (r : R) :=
  ∀ i, (ks i).1 = a.1 → P.dec (ks i).2 (P.enc (ks i).1 a.2 r) = some a.2

def clean (P : STU.Base PK SK C M R) (ks : Fin u → PK × SK) (cache : Cache ((PK × M) × S) R) :=
  ∀ a r, cache () a = some r → good P ks a.1 r

theorem update (P : STU.Base PK SK C M R) (ks : Fin u → PK × SK)
    (cache : Cache ((PK × M) × S) R) (hc : clean P ks cache) (a : (PK × M) × S) (r : R)
    (h : good P ks a.1 r) : clean P ks (cache.cacheQuery () a r) := by
  intro b v hv
  by_cases e : b = a
  · subst b; simp at hv; simpa [← hv] using h
  · exact hc b v (by simpa [e] using hv)

/-- The per-list quantity whose average is the multi-user correctness error. -/
abbrev keyLoss (P : STU.Base PK SK C M R) (ks : Fin u → PK × SK) :=
  setupFailure P ks

private theorem addressed_risk (P : STU.Base PK SK C M R) (ks : Fin u → PK × SK)
    (inj : Function.Injective (fun j => (ks j).1)) (a : PK × M) (i : Fin u) (hi : (ks i).1 = a.1) :
    (∑ r : R, probOutput ($ᵗ R) r * (if good P ks a r then 0 else 1)) =
      AdaptivePCO.loss P (PMF.uniformOfFintype R) (ks i) a.2 := by
  have one (r : R) : good P ks a r ↔ P.dec (ks i).2 (P.enc (ks i).1 a.2 r) = some a.2 := by
    refine ⟨fun h => h i hi, fun h j hj => ?_⟩
    rw [show j = i from inj (hj.trans hi.symm)]
    exact h
  simp [one, AdaptivePCO.loss, tsum_fintype, PMF.uniformOfFintype_apply]

theorem first_risk (P : STU.Base PK SK C M R) (ks : Fin u → PK × SK)
    (inj : Function.Injective (fun j => (ks j).1)) (a : PK × M) :
    (∑ r : R, probOutput ($ᵗ R) r * (if good P ks a r then 0 else 1)) ≤ keyLoss P ks := by
  by_cases addressed : ∃ i, (ks i).1 = a.1
  · obtain ⟨i,hi⟩ := addressed
    rw [addressed_risk P ks inj a i hi]
    exact loss_le_setup P ks i a.2
  · have safe (r : R) : good P ks a r := fun j hj => (addressed ⟨j,hj⟩).elim
    simp [safe]

end
end Frodo.Security.GHS.Theorem7

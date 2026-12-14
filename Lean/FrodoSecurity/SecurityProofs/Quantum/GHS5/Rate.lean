import SecurityProofs.Quantum.GHS5.Average
import SecurityProofs.GHS.FailureRate

/-! For each fixed setup the failure density of any G address is bounded
by the maximum over users and messages, provided the public keys are
distinct. The average of this maximum is the usual multi-user error. -/
namespace Frodo.Security.GHS5
open Figure5MixtureSecurity
open CorrectnessBudget (worstMessage sampleKeys multiUserFailure)
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false

variable {PK SK M R C S : Type} {u : ℕ}
  [Fintype R] [Nonempty R] [Fintype M] [Nonempty M]

/-- Encryption coins at an address for which a user with this public
key would fail to recover the message. -/
def failureSet (P : STU.Base PK SK C M R) (pk : Fin u → PK) (sk : Fin u → SK)
    (x : PK × M × S) : Finset R :=
  Finset.univ.filter fun y =>
    ∃ i, pk i = x.1 ∧ P.dec (sk i) (P.enc x.1 x.2.1 y) ≠ some x.2.1

def singleWorst (P : STU.Base PK SK C M R) (k : PK × SK) : ℝ :=
  (worstMessage (AdaptivePCO.loss P (PMF.uniformOfFintype R)) k).toReal

def worst (P : STU.Base PK SK C M R) (ks : Keys u PK SK) : ℝ :=
  (GHS.setupFailure P ks).toReal

theorem worst_nonneg (P : STU.Base PK SK C M R) (ks : Keys u PK SK) :
    0 ≤ worst P ks := ENNReal.toReal_nonneg

variable [Fintype PK] [Fintype SK]

private def badCoins (P : STU.Base PK SK C M R) (k : PK × SK) (m : M) : Finset R :=
  Finset.univ.filter fun y => P.dec k.2 (P.enc k.1 m y) ≠ some m

private theorem badCoins_le (P : STU.Base PK SK C M R) (k : PK × SK) (m : M) :
    ((badCoins P k m).card : ℝ) / Fintype.card R ≤ singleWorst P k := by
  apply le_trans (b := (AdaptivePCO.loss P (PMF.uniformOfFintype R) k m).toReal)
  · rw [AdaptivePCO.loss, ← GHS.mean_failure (fun r => P.dec k.2 (P.enc k.1 m r) = some m),
      DeferredSampling.mean, badCoins, ← Finset.sum_boole]
    apply le_of_eq
    congr 1
    exact Finset.sum_congr rfl fun y _ => by simp [ite_not]
  · exact ENNReal.toReal_mono
      (GHS.worstMessage_ne_top P k)
      (Finset.le_sup (Finset.mem_univ m))

private theorem owner (P : STU.Base PK SK C M R) (ks : Keys u PK SK) (x : PK × M × S)
    {y : R} (mem : y ∈ failureSet P (pub ks) (sec ks) x) :
    ∃ i, pub ks i = x.1 ∧ y ∈ badCoins P (ks i) x.2.1 := by
  obtain ⟨i,hi,bad⟩ := (Finset.mem_filter.mp mem).2
  refine ⟨i,hi,Finset.mem_filter.mpr ⟨Finset.mem_univ _,?_⟩⟩
  change P.dec (sec ks i) (P.enc (pub ks i) x.2.1 y) ≠ some x.2.1
  rwa [hi]

theorem failureSet_le (P : STU.Base PK SK C M R) (ks : Keys u PK SK)
    (inj : Function.Injective (pub ks)) (x : PK × M × S) :
    ((failureSet P (pub ks) (sec ks) x).card : ℝ) / Fintype.card R ≤ worst P ks := by
  by_cases addressed : ∃ i, pub ks i = x.1
  · obtain ⟨i,hi⟩ := addressed
    have sub : failureSet P (pub ks) (sec ks) x ⊆ badCoins P (ks i) x.2.1 := by
      intro y mem
      obtain ⟨j,hj,bad⟩ := owner P ks x mem
      rwa [show i = j from inj (hi.trans hj.symm)]
    apply le_trans (div_le_div_of_nonneg_right (Nat.cast_le.mpr (Finset.card_le_card sub))
      (by positivity))
    apply (badCoins_le P (ks i) x.2.1).trans
    exact ENNReal.toReal_mono (GHS.setupFailure_ne_top P ks) (GHS.worstMessage_le_setup P ks i)
  · have empty : failureSet P (pub ks) (sec ks) x = ∅ := by
      ext y
      simp
      intro mem
      obtain ⟨i,hi,_⟩ := owner P ks x mem
      exact addressed ⟨i,hi⟩
    rw [empty,Finset.card_empty,Nat.cast_zero,zero_div]
    exact worst_nonneg P ks

/-- The sum over users also covers repeated public keys with different
private keys. -/
theorem failureSet_le_sum (P : STU.Base PK SK C M R) (ks : Keys u PK SK)
    (x : PK × M × S) :
    ((failureSet P (pub ks) (sec ks) x).card : ℝ) / Fintype.card R ≤
      ∑ i, singleWorst P (ks i) := by
  let f := fun i => badCoins P (ks i) x.2.1
  have sub : failureSet P (pub ks) (sec ks) x ⊆ Finset.univ.biUnion f := by
    intro y mem
    obtain ⟨i,_,bad⟩ := owner P ks x mem
    exact Finset.mem_biUnion.mpr ⟨i,Finset.mem_univ _,bad⟩
  have bound := (Finset.card_le_card sub).trans Finset.card_biUnion_le
  refine (div_le_div_of_nonneg_right (Nat.cast_le.mpr bound) (by positivity)).trans ?_
  rw [Nat.cast_sum,Finset.sum_div]
  exact Finset.sum_le_sum fun i _ => badCoins_le P (ks i) x.2.1

/-- Independent generation gives exactly the correctness budget used
in the classical multi-user proofs. -/
theorem mean_worst_eq (P : STU.Base PK SK C M R) (keygen : PMF (PK × SK)) (u : ℕ) :
    mean (sampleKeys keygen u) (worst P) =
      (multiUserFailure keygen (AdaptivePCO.loss P (PMF.uniformOfFintype R)) u).toReal :=
  (GHS.setupFailure_mean P keygen u).symm

/-- Marginal bounds suffice even for correlated key lists. -/
theorem mean_sum_le (P : STU.Base PK SK C M R) (keys : PMF (Keys u PK SK)) (δ : ℝ)
    (one : ∀ i, mean keys (fun ks => singleWorst P (ks i)) ≤ δ) :
    mean keys (fun ks => ∑ i, singleWorst P (ks i)) ≤ u * δ := by
  calc
    _ = ∑ i, mean keys (fun ks => singleWorst P (ks i)) := mean_sum _ _
    _ ≤ ∑ _ : Fin u, δ := Finset.sum_le_sum fun i _ => one i
    _ = _ := by simp [nsmul_eq_mul]

theorem mean_worst_le (P : STU.Base PK SK C M R) (keys : PMF (Keys u PK SK)) (δ : ℝ)
    (one : ∀ i, mean keys (fun ks => singleWorst P (ks i)) ≤ δ) :
    mean keys (worst P) ≤ u * δ := by
  calc
    _ ≤ mean keys (fun ks => ∑ i, singleWorst P (ks i)) := by
      apply mean_mono
      intro ks _
      let w := worstMessage (AdaptivePCO.loss P (PMF.uniformOfFintype R))
      have finite (i : Fin u) : w (ks i) ≠ ⊤ := GHS.worstMessage_ne_top P (ks i)
      change _ ≤ ∑ i, (w (ks i)).toReal
      rw [← ENNReal.toReal_sum (fun i _ => finite i)]
      apply ENNReal.toReal_mono (ENNReal.sum_ne_top.mpr fun i _ => finite i)
      apply Finset.sup_le
      intro i hi
      exact Finset.single_le_sum (f := fun j => w (ks j)) (fun _ _ => zero_le) hi
    _ ≤ u * δ := mean_sum_le P keys δ one

end
end Frodo.Security.GHS5

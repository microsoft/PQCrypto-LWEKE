import SecurityProofs.AppendixC.UKeySeparationBound
import SecurityProofs.AppendixC.UTwoKeys

/-! Averaging the cross-user overlap over two independent generated users.
This preserves both successful decryptions and implicit rejection. -/
namespace Frodo.Security.UKeySeparation
open Games OracleSpec OracleComp UMultiTouch UChallengeGame DeferredSampling
open scoped ENNReal Classical
noncomputable section
set_option linter.unusedSectionVars false
variable {PK SK M S C R K : Type} [DecidableEq C] [DecidableEq M]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S]

abbrev Key (PK SK M : Type) := PK × (SK × PK) × M

/-- For fixed keys average the message recovery of the other user's
decryption, including its independently sampled fallback value. -/
def pairTest (P : STU.Base PK SK C M R) (G : M → S → R) (sender receiver : Key PK SK M) : ℝ :=
  mean (fun m => mean (fun s =>
    let ct := (P.enc sender.1 m (G m s),s)
    if (STU.checked P G receiver.2.1.2 receiver.2.1.1 ct).getD receiver.2.2 = m then 1 else 0))

private theorem mean_sum {I X : Type} [Fintype X] (t : Finset I) (f : I → X → ℝ) :
    mean (fun x => ∑ i ∈ t, f i x) = ∑ i ∈ t, mean (f i) := by
  unfold mean; rw [Finset.sum_comm,Finset.sum_div]

private theorem union_receivers (P : STU.Base PK SK C M R) (G : M → S → R) (ks : Keys u PK SK M) (i : Fin u) :
    risk P G ks i ≤ ∑ j ∈ Finset.univ.erase i, pairTest P G (ks i) (ks j) := by
  unfold risk pairTest
  simp_rw [←mean_sum]
  apply mean_le; intro m; apply mean_le; intro s
  by_cases h : exposed P G ks i m s
  · obtain ⟨j,ne,hit⟩ := h
    rw [if_pos (show exposed P G ks i m s from ⟨j,ne,hit⟩)]
    have hj : j ∈ Finset.univ.erase i := Finset.mem_erase.mpr ⟨ne,Finset.mem_univ _⟩
    calc
      _ = (if receive P G ks j (sourceCt P G ks i m s) = m then (1:ℝ) else 0) := by simp [hit]
      _ ≤ _ := Finset.single_le_sum (f:=fun j => if receive P G ks j (sourceCt P G ks i m s) = m then (1:ℝ) else 0)
        (fun a _ => by split_ifs <;> norm_num) hj
  · rw [if_neg h]; exact Finset.sum_nonneg fun j _ => by split <;> norm_num

variable [Fintype PK] [Fintype SK]

/-- Fixed-table probability of the ordered-pair experiment with two independently
generated users and one message/salt challenge. -/
def pairSuccess (P : STU.Base PK SK C M R) (G : M → S → R) : ℝ :=
  ∑ x, (probOutput (keyDraw P) x).toReal * ∑ y, (probOutput (keyDraw P) y).toReal * pairTest P G x y

private def avgKeys (P : STU.Base PK SK C M R) (f : Keys u PK SK M → ℝ) : ℝ :=
  ∑ ks, (probOutput (STEventTrace.keys (keyDraw P) u) ks).toReal * f ks

private theorem avg_sum (P : STU.Base PK SK C M R) (t : Finset I) (f : I → Keys u PK SK M → ℝ) :
    avgKeys P (fun ks => ∑ j ∈ t, f j ks) = ∑ j ∈ t, avgKeys P (f j) := by
  unfold avgKeys; simp only [Finset.mul_sum]; rw [Finset.sum_comm]

private theorem avg_mul (P : STU.Base PK SK C M R) (a : ℝ) (f : Keys u PK SK M → ℝ) :
    avgKeys P (fun ks => a * f ks) = a * avgKeys P f := by
  simp only [avgKeys,Finset.mul_sum]; exact Finset.sum_congr rfl fun _ _ => by ring

theorem keyDraw_total (P : STU.Base PK SK C M R) (hk : probFailure P.keygen = 0) :
    probFailure (keyDraw P) = 0 := by
  simp [keyDraw,probFailure_bind_eq_tsum,STU.draw,Games.uniform,hk]

/-- For each possible sender count each other user once, then use the iid
two-key marginal. The user's cap applies even with adaptive scheduling. -/
theorem avg_risk_pair (P : STU.Base PK SK C M R) (hk : probFailure P.keygen = 0)
    (G : M → S → R) (u cap : ℕ) :
    (∑ ks : Keys u PK SK M, (probOutput (STEventTrace.keys (keyDraw P) u) ks).toReal *
      ((cap:ℝ) * ∑ i, risk P G ks i)) ≤ ((cap*u*(u-1):ℕ):ℝ) * pairSuccess P G := by
  change avgKeys P (fun ks : Keys u PK SK M => (cap:ℝ) * ∑ i, risk P G ks i) ≤ _
  rw [avg_mul]
  have hpair (i j : Fin u) (ne : i ≠ j) : avgKeys P (fun ks => pairTest P G (ks i) (ks j)) = pairSuccess P G :=
    UTwoKeys.pair_expect (keyDraw P) (keyDraw_total P hk) i j ne (pairTest P G)
  calc
    _ ≤ (cap:ℝ) * avgKeys P (fun ks : Keys u PK SK M => ∑ i, ∑ j ∈ Finset.univ.erase i, pairTest P G (ks i) (ks j)) := by
      apply mul_le_mul_of_nonneg_left _ (by positivity)
      apply Finset.sum_le_sum; intro ks _
      apply mul_le_mul_of_nonneg_left _ ENNReal.toReal_nonneg
      exact Finset.sum_le_sum (fun i _ => union_receivers P G ks i)
    _ = (cap:ℝ) * ∑ i : Fin u, ∑ j ∈ Finset.univ.erase i, pairSuccess P G := by
      congr 1
      rw [avg_sum]; apply Finset.sum_congr rfl; intro i _
      rw [avg_sum]; apply Finset.sum_congr rfl; intro j hj
      exact hpair i j (Finset.mem_erase.mp hj).1.symm
    _ = _ := by simp [Nat.cast_mul]; ring

variable [DecidableEq S] [Fintype K] [Nonempty K] [SelectableType K]

/-- Bound the operational later cross-user first touch by counting ordered
pairs of independently generated users and challenges per sender. -/
theorem laterOther_pair (P : STU.Base PK SK C M R) (hk : probFailure P.keygen = 0)
    (G : M → S → R) (u cap : ℕ)
    (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool) :
    (probEvent (diagnose (marked P G u cap A)) (hasReason .laterOther)).toReal ≤
      ((cap*u*(u-1):ℕ):ℝ) * pairSuccess P G :=
  (laterOther_risk P G u cap A).trans (avg_risk_pair P hk G u cap)

end
end Frodo.Security.UKeySeparation

import SecurityProofs.GHS.KeyCollisions
import SecurityProofs.GHS.KeyLaw
import SecurityProofs.AppendixC.UTwoKeys
import SecurityProofs.AppendixC.SaltCollision

/-! Public keys may have an arbitrary distribution. Each unordered user
pair contributes the same probability of two independent keys agreeing. -/
namespace Frodo.Security.GHS.Theorem8
open OracleComp UCCAAverage SaltCollision
open scoped Classical ENNReal
noncomputable section

variable {u : ℕ} {PK SK C M R : Type} [Fintype PK] [Fintype SK]

private theorem public_expect (d : ProbComp (PK × SK)) (f : PK → ℝ) :
    (∑ k, (probOutput d k).toReal * f k.1) =
      ∑ pk, (probEvent d (fun x => x.1 = pk)).toReal * f pk := by
  have mass (pk : PK) : (probEvent d (fun x => x.1 = pk)).toReal =
      ∑ k, if k.1 = pk then (probOutput d k).toReal else 0 := by
    rw [probEvent_eq_tsum_ite,tsum_fintype,ENNReal.toReal_sum]
    · simp [apply_ite ENNReal.toReal]
    · intro k _
      split <;> simp
  simp_rw [mass,Finset.sum_mul]
  rw [Finset.sum_comm]
  simp [ite_mul]

private theorem pair_collision (d : ProbComp (PK × SK)) (total : probFailure d = 0)
    (i j : Fin u) (ne : i ≠ j) :
    expect (STEventTrace.keys d u) (fun ks => if (ks i).1 = (ks j).1 then 1 else 0) =
      ∑ pk, (probEvent d (fun x => x.1 = pk)).toReal ^ 2 := by
  apply (UTwoKeys.pair_expect d total i j ne (fun x y => if x.1 = y.1 then 1 else 0)).trans
  rw [public_expect d (fun pk => ∑ k, (probOutput d k).toReal * if pk = k.1 then 1 else 0)]
  apply Finset.sum_congr rfl
  intro pk _
  rw [public_expect d (fun p => if pk = p then 1 else 0)]
  simp [sq]

private def earlier (p : PairIndex u) : Fin u := ⟨p.2.val, lt_trans p.2.isLt p.1.isLt⟩

omit [Fintype PK] in
private theorem duplicate_le (pub : Fin u → PK) :
    (if Function.Injective pub then (0:ℝ) else 1) ≤
      ∑ p : PairIndex u, if pub (earlier p) = pub p.1 then 1 else 0 := by
  have nonneg (p : PairIndex u) (_ : p ∈ Finset.univ) :
      (0:ℝ) ≤ if pub (earlier p) = pub p.1 then 1 else 0 := by split <;> norm_num
  split
  · exact Finset.sum_nonneg nonneg
  · rename_i bad
    have pair : ∃ i j, i < j ∧ pub i = pub j := by
      by_contra! distinct
      apply bad
      intro i j eq
      by_contra ne
      rcases lt_or_gt_of_ne ne with lt | gt
      · exact distinct i j lt eq
      · exact distinct j i gt eq.symm
    obtain ⟨i,j,lt,eq⟩ := pair
    let p : PairIndex u := ⟨j,⟨i.val,lt⟩⟩
    have hit : pub (earlier p) = pub p.1 := eq
    exact (ite_eq_left hit).symm.le.trans (Finset.single_le_sum nonneg (Finset.mem_univ p))

/-- The public-key collision term for u independent users is bounded by
the number of user pairs times the collision probability of one key law. -/
theorem keyCollision_le [Fintype M] [Nonempty M] (P : STU.Base PK SK C M R)
    (total : probFailure P.keygen = 0) (u : ℕ) :
    keyCollision P u ≤ (u.choose 2 : ℝ) *
      (∑ pk, (probEvent P.keygen (fun x => x.1 = pk)).toReal ^ 2) := by
  rw [keyCollision, ← Extract.expect_collision]
  let hit := fun (p : PairIndex u) (ks : Fin u → PK × SK) =>
    if (ks (earlier p)).1 = (ks p.1).1 then (1:ℝ) else 0
  have count : Fintype.card (PairIndex u) = u.choose 2 := by
    rw [Fintype.card_sigma]
    simp only [Fintype.card_fin]
    rw [Fin.sum_univ_eq_sum_range (fun i => i), Finset.sum_range_id, Nat.choose_two_right]
  have same (p : PairIndex u) : expect (STEventTrace.keys P.keygen u) (hit p) =
      ∑ pk, (probEvent P.keygen (fun x => x.1 = pk)).toReal ^ 2 :=
    pair_collision P.keygen total (earlier p) p.1 (ne_of_lt p.2.isLt)
  calc
    _ ≤ expect (STEventTrace.keys P.keygen u) (fun ks => ∑ p, hit p ks) := by
      apply Finset.sum_le_sum
      intro ks _
      exact mul_le_mul_of_nonneg_left (duplicate_le (Extract.pub ks)) ENNReal.toReal_nonneg
    _ = ∑ p, expect (STEventTrace.keys P.keygen u) (hit p) := by
      simp only [expect, Finset.mul_sum]
      rw [Finset.sum_comm]
    _ = _ := by simp [same,count]

end
end Frodo.Security.GHS.Theorem8

import SecurityProofs.GHS.PointBound
import SecurityProofs.GHS.Extraction

/-! Theorem 7 for arbitrary public-key distributions. A direct bound
charges the probability of a repeated public key. Alternatively, on a
repeated list, sample a matching secret and decrypt one challenge.
Both branches share a single multi-user correctness budget. -/
namespace Frodo.Security.GHS.Theorem7
open Games OracleComp UChallenge USimulation UCCAAverage Extract
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 900000

variable {PK SK C M S R : Type} {u : ℕ} [NeZero u]
  [Fintype PK] [Fintype SK] [Fintype C] [Fintype M] [Fintype S] [Fintype R]
  [DecidableEq PK] [DecidableEq C] [DecidableEq M] [DecidableEq S] [DecidableEq R]
  [Nonempty PK] [Nonempty M] [Nonempty S] [Nonempty R] [SelectableType R]

open Theorem8.Duplicate

private def distinctOnly (dummy : M) (A : Attack u PK M S C R) : Attack u PK M S C R :=
  fun pk => if Function.Injective pk then A pk else pure (0,dummy)

private theorem stopped (dummy : M) (A : Attack u PK M S C R)
    (pk : Fin u → PK) (dup : ¬ Function.Injective pk) :
    distinctOnly dummy A pk = pure (0,dummy) := by simp [distinctOnly,dup]

private theorem restrict_cost (dummy : M) (A : Attack u PK M S C R)
    (pk : Fin u → PK) (w : ((ℕ ⊕ Unit) ⊕ (Unit ⊕ Unit)) → ℕ) (q : ℕ)
    (h : Within w (A pk) q) : Within w (distinctOnly dummy A pk) q := by
  unfold distinctOnly
  split
  · exact h
  · trivial

private theorem stop_loss (P : STU.Base PK SK C M R) (cap : ℕ) (dummy : M) (A : Attack u PK M S C R) :
    searchAdvantage (runROM (owPCA (st P) u cap A)) ≤
      searchAdvantage (runROM (owPCA (st P) u cap (distinctOnly dummy A))) +
        Theorem8.keyCollision P u := by
  rw [average, average, Theorem8.keyCollision, ← Extract.expect_collision]
  simp only [expect, ← Finset.sum_add_distrib, ← mul_add]
  apply Finset.sum_le_sum
  intro ks _
  apply mul_le_mul_of_nonneg_left _ ENNReal.toReal_nonneg
  by_cases inj : Function.Injective (pub ks)
  · simp [distinctOnly,inj]
  · rw [stopped _ _ _ inj, value_pure, ite_eq_right inj, zero_add]
    exact value_le_one P cap ks _

/-- No additional key generations. The check-free case has no correctness
term, even with many users or challenges and a large hash-query budget. -/
theorem per_user_direct (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (cap q p t : ℕ) (dummy : M) (A : Attack u PK M S C R)
    (queries : ∀ pk, Within jointCost (A pk) q) (checks : ∀ pk, Within pcoCost (A pk) p) :
    ∃ (B : Lemma2.BaseTest u PK M C) (ok : probFailure (Lemma2.experiment P cap B) = 0),
      searchAdvantage (runROM (owPCA (st P) u cap A)) ≤
        4 * advantage (Lemma2.experiment P cap B) ok + (cap:ℝ)/Fintype.card M +
        saltCost u cap q t (Fintype.card M) (Fintype.card S) +
        (if p = 0 then 0 else (q:ℝ)*Theorem8.delta P total u) + Theorem8.keyCollision P u := by
  have single : SingleOnDuplicates (distinctOnly dummy A) := by
    intro pk dup
    rw [stopped _ _ _ dup]
    exact ⟨trivial,trivial,trivial⟩
  obtain ⟨B,ok,b⟩ := point_bound P total cap q p t dummy (distinctOnly dummy A)
    (fun pk => restrict_cost dummy A pk _ _ (queries pk))
    (fun pk => restrict_cost dummy A pk _ _ (checks pk)) single
  exact ⟨B,ok,(stop_loss P cap dummy A).trans
    (add_le_add (b.trans (add_le_add le_rfl (distinctCost_le P total u q p))) le_rfl)⟩

private theorem checks_le (a : OracleComp (Source u PK M S C R) (Fin u × M))
    (q : ℕ) (h : Within jointCost a q) : Within pcoCost a q := by
  induction a using OracleComp.inductionOn generalizing q with
  | pure | failure => trivial
  | query_bind i x k ih =>
    obtain ⟨limit, rest⟩ := h
    have le : pcoCost i ≤ jointCost i := Nat.le_add_left _ _
    exact ⟨le.trans limit, fun y => (ih y _ (rest y)).mono (Nat.sub_le_sub_left le _)⟩

private def duplicateCost (P : STU.Base PK SK C M R) (u q : ℕ) : ℝ :=
  expect (STEventTrace.keys P.keygen u) (fun ks =>
    if Function.Injective (pub ks) then 0 else (q:ℝ)*(keyLoss P ks).toReal)

theorem cover_one (P : STU.Base PK SK C M R) (q : ℕ) (hq : 0 < q)
    (ks : Fin u → PK × SK) (j : Fin u) :
    DeferredSampling.mean (fun m =>
      (AdaptivePCO.loss P (PMF.uniformOfFintype R) (ks j) m).toReal) ≤
      (q:ℝ)*(keyLoss P ks).toReal := by
  refine le_trans ?_ (le_mul_of_one_le_left ENNReal.toReal_nonneg (by exact_mod_cast hq))
  refine (DeferredSampling.mean_le _ (fun _ => (keyLoss P ks).toReal) ?_).trans_eq
    (DeferredSampling.mean_const _)
  intro m
  exact ENNReal.toReal_mono (setupFailure_ne_top P ks) (loss_le_setup P ks j m)

private theorem disjoint (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (u q : ℕ) (hq : 0 < q) :
    distinctCost P u q q + duplicateCost P u q = (q:ℝ)*Theorem8.delta P total u := by
  rw [← keyLoss_mean P total u q]
  simp only [distinctCost, duplicateCost, expect, ← Finset.sum_add_distrib, ← mul_add,
    hq.ne', ne_eq, not_false_eq_true, true_and]
  apply Finset.sum_congr rfl
  intro ks _
  split <;> simp

/-- Theorem 7 with the paper's q·δ(u) charge. The joint budget counts
public G queries and plaintext checks on the same execution. The bound
holds for every salt threshold and every cutoff on extra KeyGen calls. -/
theorem per_user (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (cap q t T : ℕ) (hc : 0 < cap) (hq : 0 < q) (dummy : M) (A : Attack u PK M S C R)
    (queries : ∀ pk, Within jointCost (A pk) q) :
    ∃ (B : Lemma2.BaseTest u PK M C) (ok : probFailure (Lemma2.experiment P cap B) = 0),
      searchAdvantage (runROM (owPCA (st P) u cap A)) ≤
        4 * advantage (Lemma2.experiment P cap B) ok + (cap:ℝ)/Fintype.card M +
        saltCost u cap q t (Fintype.card M) (Fintype.card S) +
        (q:ℝ)*Theorem8.delta P total u + Theorem8.residual P u T := by
  unfold Theorem8.residual
  rw [min_def]
  split
  · simpa only [ite_eq_right hq.ne'] using per_user_direct P total cap q q t dummy A queries
      (fun pk => checks_le _ _ (queries pk))
  let D := distinctOnly dummy A
  let E := improve P dummy T D
  have single : SingleOnDuplicates E := fun pk h =>
    ⟨improve_no_reads P dummy T D pk h, improve_no_checks P dummy T D pk h,
      improve_few P dummy T D pk h⟩
  have joint (pk) : Within jointCost (E pk) q :=
    improve_budget P dummy T D jointCost (fun _ => rfl) rfl pk q
      (restrict_cost dummy A pk _ _ (queries pk))
  obtain ⟨B,ok,b⟩ := point_bound P total cap q q t dummy E joint
    (fun pk => checks_le _ _ (joint pk)) single
  have gain := improve_stopped P total cap hc dummy T D (stopped dummy A)
    (fun ks => (q:ℝ)*(keyLoss P ks).toReal) (cover_one P q hq)
  have upper := stop_loss P cap dummy A
  have both := disjoint P total u q hq
  unfold duplicateCost at both
  unfold E D at b
  unfold D at gain
  exact ⟨B,ok,by linarith only [gain, upper, both, b]⟩

/-- Explicit condition on scheme and resource parameters alone for
recovering the printed expression in the ordinary random-salt game. -/
theorem paper_bound (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (cap q t T : ℕ) (hc : 0 < cap) (hq : 0 < q) (dummy : M) (A : Attack u PK M S C R)
    (queries : ∀ pk, Within jointCost (A pk) q)
    (slack : (u:ℝ)*cap.choose (t+1)/(Fintype.card S:ℝ)^t +
        (u:ℝ)*cap.choose 2/((Fintype.card M:ℝ)*Fintype.card S) + Theorem8.residual P u T ≤
      (t:ℝ)*q/Fintype.card M) :
    ∃ (B : Lemma2.BaseTest u PK M C) (ok : probFailure (Lemma2.experiment P cap B) = 0),
      searchAdvantage (runROM (owPCA (st P) u cap A)) ≤
        paperBound q t cap (Fintype.card M) (Theorem8.delta P total u)
          (advantage (Lemma2.experiment P cap B) ok) := by
  obtain ⟨B,ok,h⟩ := per_user P total cap q t T hc hq dummy A queries
  refine ⟨B,ok,h.trans ?_⟩
  unfold saltCost paperBound
  simp only [div_eq_mul_inv] at slack ⊢
  linarith only [slack]

/-- With at most one challenge per user, neither salt overload nor pair
repetition can occur within a user. The printed bound holds for any positive
joint cap on direct G queries and plaintext checks. -/
theorem one_per_user (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (q : ℕ) (hq : 0 < q) (dummy : M) (A : Attack u PK M S C R)
    (queries : ∀ pk, Within jointCost (A pk) q) :
    ∃ (B : Lemma2.BaseTest u PK M C) (ok : probFailure (Lemma2.experiment P 1 B) = 0),
      searchAdvantage (runROM (owPCA (st P) u 1 A)) ≤
        paperBound q 1 1 (Fintype.card M) (Theorem8.delta P total u)
          (advantage (Lemma2.experiment P 1 B) ok) := by
  apply paper_bound P total 1 q 1 (Fintype.card M * u.choose 2) (by decide) hq dummy A queries
  simp only [Nat.choose_eq_zero_of_lt (by decide : 1 < 2), Nat.cast_zero, mul_zero,
    zero_div, zero_add, Nat.cast_one, one_mul]
  exact (Theorem8.residual_cutoff P u).trans
    (div_le_div_of_nonneg_right (by exact_mod_cast hq) (by positivity))

end
end Frodo.Security.GHS.Theorem7

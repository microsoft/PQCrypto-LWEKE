import SecurityProofs.GHS.PerUser
import SecurityProofs.GHS.Pair
import SecurityProofs.GHS.PairSearch
import SecurityProofs.GHS.TestDraw

/-! Theorem 7 without a public-key collision term. A list of u−1
independent private key pairs suffices for arbitrary key distributions.
The bound names the two possible IND-CPA tests to retain their costs. -/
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

private theorem average_step (P : STU.Base PK SK C M R) (cap q t : ℕ) (hc : 0 < cap)
    (hq : 0 < q) (ks : Fin u → PK × SK) (ys : Fin (u-1) → PK × SK)
    (dummy : M) (A : Attack u PK M S C R) (queries : Within jointCost (A (pub ks)) q)
    (value : ℝ) (one : value ≤ 1)
    (hop : Function.Injective (pub ks) → value ≤ score P cap ks (A (pub ks)) +
      hit P cap ks dummy true (A (pub ks)) + (q:ℝ) * (keyLoss P ks).toReal) :
    let fee := (q:ℝ) * (keyLoss P ks).toReal
    let f := fun b => Pair.paid (pub ks) ys b (Theorem8.Duplicate.win P) 0
    let g := fun b => contribution P cap ks dummy (onList P dummy A ys b (pub ks))
    value - fee - saltCost u cap q t (Fintype.card M) (Fintype.card S) +
        (f true + f false)/2 ≤
      (g true + g false)/2 + (if Pair.clear (pub ks) ys then 0 else 1 - fee) := by
  dsimp only
  have step := paired_score_step P cap q t hc hq ks dummy A queries value one hop ys
  linarith only [step true, step false]

private theorem paired_average (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (cap q t : ℕ) (hc : 0 < cap) (hq : 0 < q) (dummy : M) (A : Attack u PK M S C R)
    (value : (Fin u → PK × SK) → ℝ) (queries : ∀ pk, Within jointCost (A pk) q)
    (one : ∀ ks, value ks ≤ 1)
    (hop : ∀ ks, Function.Injective (pub ks) → value ks ≤ score P cap ks (A (pub ks)) +
      hit P cap ks dummy true (A (pub ks)) + (q:ℝ) * (keyLoss P ks).toReal) :
    expect (STEventTrace.keys P.keygen u) value -
        (q:ℝ)*Theorem8.delta P total u -
        saltCost u cap q t (Fintype.card M) (Fintype.card S) ≤
      expect (STEventTrace.keys P.keygen u) (fun ks =>
        contribution P cap ks dummy (paired P dummy A (pub ks))) := by
  let risk := fun ks : Fin u → PK × SK => (q:ℝ) * (keyLoss P ks).toReal
  let w := Theorem8.Duplicate.win P
  have h (ks : Fin u → PK × SK) (i : Fin u) : 1 - risk ks ≤ w (ks i) :=
    sub_le_sub_left (cover_one P q hq ks i) 1
  let cost := saltCost u cap q t (Fintype.card M) (Fintype.card S)
  let f := fun (ks : Fin u → PK × SK) (_ : Fin (u-1) → PK × SK) =>
    value ks - risk ks - cost
  let pay := fun (ks : Fin u → PK × SK) (ys : Fin (u-1) → PK × SK) =>
    (Pair.paid (pub ks) ys true w 0 + Pair.paid (pub ks) ys false w 0)/2
  let stop := fun (ks : Fin u → PK × SK) (ys : Fin (u-1) → PK × SK) =>
    if Pair.clear (pub ks) ys then 0 else 1 - risk ks
  let tested := fun (ks : Fin u → PK × SK) (ys : Fin (u-1) → PK × SK) =>
    (contribution P cap ks dummy (onList P dummy A ys true (pub ks)) +
      contribution P cap ks dummy (onList P dummy A ys false (pub ks)))/2
  have pairedPay : Swap.avg P.keygen stop ≤ Swap.avg P.keygen pay :=
    Pair.bound P.keygen w risk h 0
  have step : Swap.avg P.keygen f + Swap.avg P.keygen pay ≤
      Swap.avg P.keygen tested + Swap.avg P.keygen stop := by
    rw [← Swap.avg_add, ← Swap.avg_add]
    exact Swap.avg_le _ _ _ (fun ks ys => average_step P cap q t hc hq ks ys dummy A (queries _)
      (value ks) (one ks) (hop ks))
  have combined : Swap.avg P.keygen f ≤ Swap.avg P.keygen tested :=
    le_of_add_le_add_right (step.trans (add_le_add le_rfl pairedPay))
  simp_rw [contribution_paired]
  refine le_trans (le_of_eq ?_) combined
  rw [← keyLoss_mean P total]
  have sub {X : Type} [Fintype X] (d : ProbComp X) (a b : X → ℝ) :
      expect d (fun x => a x - b x) = expect d a - expect d b := by
    simp only [expect, mul_sub, Finset.sum_sub_distrib]
  simp only [Swap.avg, f, expect_const _ (UTwoKeys.keys_total _ total (u-1)), sub,
    expect_const _ (UTwoKeys.keys_total _ total u)]
  rfl

private theorem contribution_bound (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (cap : ℕ) (dummy : M) (A : Attack u PK M S C R) :
    ∃ (b : Bool) (ok : probFailure (Lemma2.experiment P cap (test cap dummy P A b)) = 0),
      expect (STEventTrace.keys P.keygen u) (fun ks =>
        contribution P cap ks dummy (A (pub ks))) ≤
      4 * advantage (Lemma2.experiment P cap (test cap dummy P A b)) ok +
        (cap:ℝ)/Fintype.card M := by
  obtain ⟨B, ok, choice, h⟩ := public_witness P total u cap dummy (compile P A)
  have named : ∃ b, B = test cap dummy P A b := by
    rcases choice with left | right
    · exact ⟨true, left⟩
    · exact ⟨false, right⟩
  obtain ⟨b,rfl⟩ := named
  refine ⟨b,ok,?_⟩
  rw [← point_public P cap A] at h
  have branch_eq (x : Bool) :
      searchAdvantage (runROM (branch P u cap dummy x (compile P A))) =
      expect (STEventTrace.keys P.keygen u) (fun ks => hit P cap ks dummy x (A (pub ks))) :=
    key_average P (fun ks => online P (pub ks) dummy x (compile P A (pub ks))
      (Hist.empty (limit:=cap)) ∅ ∅)
  have fresh :
      searchAdvantage (runROM (freshGame P cap A)) =
      expect (STEventTrace.keys P.keygen u) (fun ks => score P cap ks (A (pub ks))) :=
    key_average P (fun ks => play P false ks (A (pub ks)) (Hist.empty (limit:=cap)))
  erw [fresh, branch_eq, branch_eq] at h
  simp only [contribution, expect, mul_sub, mul_add, Finset.sum_sub_distrib,
    Finset.sum_add_distrib]
  exact sub_le_iff_le_add.mpr h

/-- The paired solver consults the input attack only on injective lists. -/
theorem paired_congr (P : STU.Base PK SK C M R) (dummy : M) (A D : Attack u PK M S C R)
    (eq : ∀ pk, Function.Injective pk → D pk = A pk) :
    paired P dummy D = paired P dummy A := by
  funext pk
  unfold paired
  congr 1
  funext ys
  unfold tieBreak
  congr 1
  funext coin
  unfold onList
  split
  · rename_i h
    rw [eq pk (Pair.clear_inj pk ys h)]
  · rfl

/-- A score can count the first overlap without requiring the solver
to return the matching plaintext. On a repeated key list its entire
contribution may be charged to the private-key matching branch. -/
theorem paired_score_bound (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (cap q t : ℕ) (hc : 0 < cap) (hq : 0 < q) (dummy : M) (A : Attack u PK M S C R)
    (value : (Fin u → PK × SK) → ℝ) (queries : ∀ pk, Within jointCost (A pk) q)
    (one : ∀ ks, value ks ≤ 1)
    (hop : ∀ ks, Function.Injective (pub ks) → value ks ≤ score P cap ks (A (pub ks)) +
      hit P cap ks dummy true (A (pub ks)) + (q:ℝ) * (keyLoss P ks).toReal) :
    ∃ (b : Bool) (ok : probFailure
        (Lemma2.experiment P cap (test cap dummy P (paired P dummy A) b)) = 0),
      expect (STEventTrace.keys P.keygen u) value ≤
        4 * advantage (Lemma2.experiment P cap (test cap dummy P (paired P dummy A) b)) ok +
        (cap:ℝ)/Fintype.card M + saltCost u cap q t (Fintype.card M) (Fintype.card S) +
        (q:ℝ)*Theorem8.delta P total u := by
  obtain ⟨b, ok, h⟩ := contribution_bound P total cap dummy (paired P dummy A)
  have joint := paired_average P total cap q t hc hq dummy A value queries one hop
  exact ⟨b, ok, sub_le_iff_le_add.mp (sub_le_iff_le_add.mp (joint.trans h))⟩

/-- The chosen tester works simultaneously for every solver agreeing
with A on distinct lists. In particular, the choice between the two
tests is independent of the duplicate-key strategy in Theorem 8. -/
theorem paired_bound (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (cap q t : ℕ) (hc : 0 < cap) (hq : 0 < q) (dummy : M) (A : Attack u PK M S C R) :
    ∃ (b : Bool) (ok : probFailure
        (Lemma2.experiment P cap (test cap dummy P (paired P dummy A) b)) = 0),
      ∀ D : Attack u PK M S C R, (∀ pk, Within jointCost (D pk) q) →
        (∀ pk, Function.Injective pk → D pk = A pk) →
      searchAdvantage (runROM (owPCA (st P) u cap D)) ≤
        4 * advantage (Lemma2.experiment P cap (test cap dummy P (paired P dummy A) b)) ok +
        (cap:ℝ)/Fintype.card M + saltCost u cap q t (Fintype.card M) (Fintype.card S) +
        (q:ℝ)*Theorem8.delta P total u := by
  obtain ⟨b, ok, h⟩ := contribution_bound P total cap dummy (paired P dummy A)
  refine ⟨b, ok, ?_⟩
  intro D queries eq
  have joint := paired_average P total cap q t hc hq dummy D (fun ks => realScore P cap ks D)
    queries (fun _ => (ENNReal.toReal_mono ENNReal.one_ne_top probOutput_le_one).trans_eq
      ENNReal.toReal_one)
    (fun ks inj => joint_real P ks dummy _ cap q true (queries _) (fun _ => inj) (by simp))
  rw [paired_congr P dummy A D eq] at joint
  have point :
      searchAdvantage (runROM (pointGame P cap D)) =
      expect (STEventTrace.keys P.keygen u) (fun ks => realScore P cap ks D) :=
    key_average P (fun ks => play P true ks (D (pub ks)) (Hist.empty (limit:=cap)))
  erw [point_secret P cap D, point]
  exact sub_le_iff_le_add.mp (sub_le_iff_le_add.mp (joint.trans h))

end
end Frodo.Security.GHS.Theorem7

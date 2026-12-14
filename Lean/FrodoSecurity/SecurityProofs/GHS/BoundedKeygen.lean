import SecurityProofs.GHS.PairedBound
import SecurityProofs.GHS.PairCount
import SecurityProofs.GHS.KeygenCalls

/-! Counted implementation of the two paired IND-CPA tests. After the
message tape (only for the recovery test), a single list sampler makes
the private KeyGen calls. A table of public-key comparisons suffices to
select the branch. The continuation has no access to the sampler. -/
namespace Frodo.Security.GHS.Theorem7
open Games OracleComp UChallenge USimulation UCCAAverage Extract
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 900000

open STBaseIND STChallenge

variable {PK SK C M S R : Type} {u : ℕ} [NeZero u]
  [Fintype PK] [Fintype SK] [Fintype C] [Fintype M] [Fintype S] [Fintype R]
  [DecidableEq PK] [DecidableEq C] [DecidableEq M] [DecidableEq S] [DecidableEq R]
  [Nonempty PK] [Nonempty M] [Nonempty S] [Nonempty R] [SelectableType R]

private def selected (P : STU.Base PK SK C M R) (dummy : M) (A : Attack u PK M S C R)
    (result : Bool × Option (Fin u × SK)) : Attack u PK M S C R := fun pk =>
  if result.1 then A pk else
    match result.2 with
    | some (i,sk) => probeMatch P dummy pk i sk
    | none => pure (0,dummy)

/-- The remaining computation depends only on the input attack, the
public encryption algorithm, the decoder and the result of the scan. -/
def afterScan (cap : ℕ) (dummy : M) (P : STU.Base PK SK C M R)
    (A : Attack u PK M S C R) (b : Bool) (pk : Fin u → PK) (t : Tape u cap M)
    (result : Bool × Option (Fin u × SK)) : INDComp Trivial u M C Bool :=
  postTest cap dummy P (selected P dummy A result) b pk t

theorem afterScan_keygen (cap : ℕ) (dummy : M) (P : STU.Base PK SK C M R)
    (A : Attack u PK M S C R) (b : Bool) (pk : Fin u → PK) (t : Tape u cap M)
    (result : Bool × Option (Fin u × SK)) (d : ProbComp (PK × SK)) :
    afterScan cap dummy {P with keygen := d} A b pk t result =
      afterScan cap dummy P A b pk t result :=
  KeygenCalls.postTest_keygen cap dummy P (selected P dummy A result) b pk t d

/-- Only the KeygenCalls.requests stage uses the key generator.
The tie-breaking bit is independent of the two key lists. -/
def countedTest (cap : ℕ) (dummy : M) (P : STU.Base PK SK C M R)
    (A : Attack u PK M S C R) (b : Bool) : Lemma2.BaseTest u PK M C := fun pk =>
  privateDraw (setup u cap dummy b) fun t =>
  privateDraw (KeygenCalls.serve P.keygen (KeygenCalls.requests PK SK (u-1))) fun ys =>
  privateDraw (uniform Bool) fun coin =>
  privateDraw (simulateQ (fixedHandler (Pair.answers pk ys))
    (Pair.countedScan (u:=u) (fun j => (ys j).2) coin)) (afterScan cap dummy P A b pk t)

private theorem selected_eq (P : STU.Base PK SK C M R) (dummy : M) (A : Attack u PK M S C R)
    (pk : Fin u → PK) (ys : Fin (u-1) → PK × SK) (coin : Bool) :
    selected P dummy A (decide (Pair.clear pk ys), Pair.pick pk ys coin) pk =
      onList P dummy A ys coin pk := by
  simp only [selected, onList, decide_eq_true_eq]
  rfl

private theorem post_congr (cap : ℕ) (dummy : M) (P : STU.Base PK SK C M R)
    (A B : Attack u PK M S C R) (b : Bool) (pk : Fin u → PK) (t : Tape u cap M)
    (eq : A pk = B pk) :
    postTest cap dummy P A b pk t = postTest cap dummy P B b pk t := by
  change postTest cap dummy P (fun _ => A pk) b pk t =
    postTest cap dummy P (fun _ => B pk) b pk t
  rw [eq]

/-- Equality as oracle programs, including the order of the draws. -/
theorem counted_eq (cap : ℕ) (dummy : M) (P : STU.Base PK SK C M R)
    (A : Attack u PK M S C R) (b : Bool) :
    countedTest cap dummy P A b = test cap dummy P (paired P dummy A) b := by
  funext pk
  unfold countedTest paired
  rw [KeygenCalls.serve_requests, test_draw cap dummy P _ (tieBreak P dummy A)]
  congr 1
  funext t
  congr 1
  funext ys
  unfold tieBreak
  rw [post_draw cap dummy P _ (onList P dummy A ys)]
  congr 1
  funext coin
  rw [Pair.countedScan_correct pk ys coin]
  exact post_congr cap dummy P _ _ b pk t (selected_eq P dummy A pk ys coin)

/-- The two preprocessing budgets are worst-case query counts, including
the case of a public key of arbitrarily small probability. -/
def preprocessing (PK SK : Type) (u : ℕ) : Prop :=
  Within (fun _ => 1) (KeygenCalls.requests PK SK (u-1)) (u-1) ∧
  ∀ (sk : Fin (u-1) → SK) (coin : Bool),
    Within (fun _ => 1) (Pair.countedScan (u:=u) sk coin) (u*(u-1))

theorem preprocessing_bound (PK SK : Type) (u : ℕ) : preprocessing PK SK u :=
  ⟨KeygenCalls.budget PK SK (u-1), Pair.scan_budget u⟩

/-- Theorem 7 for the counted tester, with no key-collision loss. The
budget q counts direct G queries and plaintext checks jointly. -/
theorem bounded_keygen (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (cap q t : ℕ) (hc : 0 < cap) (hq : 0 < q) (dummy : M) (A : Attack u PK M S C R)
    (queries : ∀ pk, Within jointCost (A pk) q) :
    ∃ (b : Bool) (ok : probFailure (Lemma2.experiment P cap (countedTest cap dummy P A b)) = 0),
      preprocessing PK SK u ∧
      searchAdvantage (runROM (owPCA (st P) u cap A)) ≤
        4 * advantage (Lemma2.experiment P cap (countedTest cap dummy P A b)) ok +
        (cap:ℝ)/Fintype.card M + saltCost u cap q t (Fintype.card M) (Fintype.card S) +
        (q:ℝ)*Theorem8.delta P total u := by
  obtain ⟨b, ok, h⟩ := paired_bound P total cap q t hc hq dummy A
  refine ⟨b, ?_⟩
  rw [counted_eq]
  exact ⟨ok, preprocessing_bound PK SK u, h A queries (fun _ _ => rfl)⟩

/-- Sufficient numerical condition for the published right-hand side
with the same bounded preprocessing and independent salts. -/
theorem bounded_paper (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (cap q t : ℕ) (hc : 0 < cap) (hq : 0 < q) (dummy : M) (A : Attack u PK M S C R)
    (queries : ∀ pk, Within jointCost (A pk) q)
    (slack : (u:ℝ)*cap.choose (t+1)/(Fintype.card S:ℝ)^t +
        (u:ℝ)*cap.choose 2/((Fintype.card M:ℝ)*Fintype.card S) ≤ (t:ℝ)*q/Fintype.card M) :
    ∃ (b : Bool) (ok : probFailure (Lemma2.experiment P cap (countedTest cap dummy P A b)) = 0),
      preprocessing PK SK u ∧
      searchAdvantage (runROM (owPCA (st P) u cap A)) ≤
        paperBound q t cap (Fintype.card M) (Theorem8.delta P total u)
          (advantage (Lemma2.experiment P cap (countedTest cap dummy P A b)) ok) := by
  obtain ⟨b,ok,cost,h⟩ := bounded_keygen P total cap q t hc hq dummy A queries
  refine ⟨b,ok,cost,h.trans ?_⟩
  unfold saltCost paperBound
  simp only [div_eq_mul_inv] at slack ⊢
  linarith only [slack]

/-- With one challenge per user the extra salt terms vanish, even when
all users share the same public key. -/
theorem bounded_one_per_user (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (q : ℕ) (hq : 0 < q) (dummy : M) (A : Attack u PK M S C R)
    (queries : ∀ pk, Within jointCost (A pk) q) :
    ∃ (b : Bool) (ok : probFailure (Lemma2.experiment P 1 (countedTest 1 dummy P A b)) = 0),
      preprocessing PK SK u ∧
      searchAdvantage (runROM (owPCA (st P) u 1 A)) ≤
        4 * advantage (Lemma2.experiment P 1 (countedTest 1 dummy P A b)) ok +
        (1+(q:ℝ))/Fintype.card M + (q:ℝ)*Theorem8.delta P total u := by
  obtain ⟨b,ok,cost,h⟩ := bounded_keygen P total 1 q 1 (by decide) hq dummy A queries
  refine ⟨b,ok,cost,h.trans_eq ?_⟩
  simp only [saltCost, Nat.choose_eq_zero_of_lt (by decide : 1 < 2), Nat.cast_zero,
    mul_zero, zero_div, add_zero, Nat.cast_one, mul_one, add_div, add_assoc]

end
end Frodo.Security.GHS.Theorem7

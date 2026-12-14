import SecurityProofs.GHS.JointPlay
import SecurityProofs.GHS.DuplicateGame
import SecurityProofs.GHS.PointReduction
import SecurityProofs.GHS.PointSingle
import SecurityProofs.GHS.LocalTrace

/-! The GHS point-query proof keeps the public key in every recorded address.
A repeated-key list is handled separately, with no public reads or plaintext
checks and at most one challenge, so neither game hop incurs a loss there. -/
namespace Frodo.Security.GHS.Theorem7
open Games OracleComp UChallenge USimulation UCCAAverage Extract
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 900000

variable {PK SK C M S R : Type} {u : ℕ}
  [Fintype PK] [Fintype SK] [Fintype C] [Fintype M] [Fintype S] [Fintype R]
  [DecidableEq PK] [DecidableEq C] [DecidableEq M] [DecidableEq S] [DecidableEq R]
  [Nonempty PK] [Nonempty M] [Nonempty S] [Nonempty R] [SelectableType R]

/-- Sufficient restrictions on the repeated-key branch alone. -/
def SingleOnDuplicates (A : Attack u PK M S C R) : Prop :=
  ∀ pk, ¬ Function.Injective pk →
    Within STEventTrace.hashCost (A pk) 0 ∧ Within pcoCost (A pk) 0 ∧ Within challengeCost (A pk) 1

def saltCost (u cap q t messages salts : ℕ) : ℝ :=
  (q:ℝ)*t/messages + (u:ℝ)*cap.choose (t+1)/(salts:ℝ)^t +
    (u:ℝ)*cap.choose 2/((messages:ℝ)*salts)

private theorem dummy_bound (P : STU.Base PK SK C M R) (cap q t : ℕ)
    (dummy : M) (A : Attack u PK M S C R)
    (queries : ∀ pk, Within jointCost (A pk) q) (single : SingleOnDuplicates A) :
    searchAdvantage (runROM (branch P u cap dummy false (compile P A))) ≤
      saltCost u cap q t (Fintype.card M) (Fintype.card S) := by
  change (probOutput (close ∅ (drawKeys (H:=Points PK M S R) (liftM P.keygen) u >>= _)) true).toReal ≤ _
  rw [STEventTrace.lift_keys, close_draw]
  have nn : 0 ≤ saltCost u cap q t (Fintype.card M) (Fintype.card S) := by
    unfold saltCost
    positivity
  apply STChance.bounded_continuation _ _ _ nn
  intro ks
  let pk := pub ks
  change searchAdvantage (runROM (online P pk dummy false (compile P A pk)
    (Hist.empty (limit:=cap)) ∅ ∅)) ≤ _
  by_cases inj : Function.Injective pk
  · exact online_bound P pk inj dummy (compile P A pk) cap q 0 t
      (compile_cost P pk (A pk) q (queries pk))
  obtain ⟨hg,hp,hc⟩ := single pk inj
  have none : Within jointCost (A pk) 0 := UEmbedSolver.within_add _ _ _ 0 0 hg hp
  exact (online_single P pk dummy _ cap (compile_cost P pk _ _ none)
    (compile_challenges P pk _ _ hc)).trans_le nn

/-- Expected correctness loss on the distinct-key branch. Repeated lists
and executions without plaintext checks incur zero loss in this step. -/
def distinctCost (P : STU.Base PK SK C M R) (u q p : ℕ) : ℝ :=
  expect (STEventTrace.keys P.keygen u) (fun ks =>
    if p ≠ 0 ∧ Function.Injective (pub ks) then (q:ℝ)*(keyLoss P ks).toReal else 0)

theorem keyLoss_mean (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0) (u q : ℕ) :
    expect (STEventTrace.keys P.keygen u) (fun ks => (q:ℝ)*(keyLoss P ks).toReal) =
      (q:ℝ) * Theorem8.delta P total u := by
  rw [Theorem8.Duplicate.risk_mean]
  simp only [expect, Finset.mul_sum]
  exact Finset.sum_congr rfl fun _ _ => mul_left_comm _ _ _

theorem distinctCost_le (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (u q p : ℕ) :
    distinctCost P u q p ≤ if p = 0 then 0 else (q:ℝ) * Theorem8.delta P total u := by
  by_cases h : p = 0
  · simp [distinctCost, h, expect]
  rw [ite_eq_right h, ← keyLoss_mean P total u q]
  apply UCandidateAverage.expect_le
  intro ks
  split
  · exact le_rfl
  · exact mul_nonneg (by positivity) ENNReal.toReal_nonneg

theorem key_average (P : STU.Base PK SK C M R)
    (f : (Fin u → PK × SK) → PublicComp (Points PK M S R) Bool) :
    searchAdvantage (runROM (drawKeys (liftM P.keygen) u >>= f)) =
      expect (STEventTrace.keys P.keygen u) (fun ks => (probOutput (close ∅ (f ks)) true).toReal) := by
  change (probOutput (close ∅ (drawKeys (liftM P.keygen) u >>= f)) true).toReal = _
  rw [STEventTrace.lift_keys, close_draw, bind_mass]

/-- Conditional form of the joint game bound in real probabilities. -/
theorem joint_real (P : STU.Base PK SK C M R) (ks : Fin u → PK × SK) (dummy : M)
    (a : OracleComp (Source u PK M S C R) (Fin u × M)) (cap q : ℕ) (flag : Bool)
    (hq : Within jointCost a q) (inj : flag = true → Function.Injective (pub ks))
    (no : flag = false → Within pcoCost a 0) :
    (probOutput (close ∅ (play P true ks a (Hist.empty (limit:=cap)))) true).toReal ≤
      (probOutput (close ∅ (play P false ks a (Hist.empty (limit:=cap)))) true).toReal +
      (probOutput (close ∅ (online P (pub ks) dummy true
        (compileAt P (pub ks) a) (Hist.empty (limit:=cap)) ∅ ∅)) true).toReal +
      (if flag then (q:ℝ) * (keyLoss P ks).toReal else 0) := by
  have bound := joint_play P ks dummy a cap q flag hq inj no
  have fin : keyLoss P ks ≠ ⊤ := setupFailure_ne_top P ks
  have finiteFee : (if flag then (q:ℝ≥0∞)*keyLoss P ks else 0) ≠ ⊤ := by
    split <;> finiteness
  have realBound := ENNReal.toReal_mono (ENNReal.add_ne_top.mpr
    ⟨ENNReal.add_ne_top.mpr ⟨probOutput_ne_top, probOutput_ne_top⟩,finiteFee⟩) bound
  rw [ENNReal.toReal_add (ENNReal.add_ne_top.mpr ⟨probOutput_ne_top, probOutput_ne_top⟩)
    finiteFee, ENNReal.toReal_add probOutput_ne_top probOutput_ne_top] at realBound
  simpa only [apply_ite ENNReal.toReal, ENNReal.toReal_mul,
    ENNReal.toReal_natCast, ENNReal.toReal_zero] using! realBound

/-- Compare the original search directly with a fresh search and the
first overlap. A challenge point is either hidden or already counted
by the overlap event. Only fresh public points need a correctness charge. -/
private theorem combined_hop (P : STU.Base PK SK C M R) (cap q p : ℕ) (dummy : M)
    (A : Attack u PK M S C R) (queries : ∀ pk, Within jointCost (A pk) q)
    (checks : ∀ pk, Within pcoCost (A pk) p) (single : SingleOnDuplicates A) :
    searchAdvantage (runROM (owPCA (st P) u cap A)) ≤
      searchAdvantage (runROM (owPCA (freshScheme P S) u cap
        (fun pk => STFigure6.embed (compile P A pk)))) +
      searchAdvantage (runROM (branch P u cap dummy true (compile P A))) + distinctCost P u q p := by
  trans searchAdvantage (runROM (pointGame P cap A))
  · exact (point_secret P cap A).le
  rw [← point_public P cap A]
  unfold pointGame freshGame branch
  change _ ≤ _ + searchAdvantage (runROM
    (drawKeys (H:=Points PK M S R) (liftM P.keygen) u >>= _)) + _
  simp only [key_average P, distinctCost, expect, ← Finset.sum_add_distrib, ← mul_add]
  apply Finset.sum_le_sum
  intro ks _
  apply mul_le_mul_of_nonneg_left _ ENNReal.toReal_nonneg
  let flag := decide (p ≠ 0 ∧ Function.Injective (pub ks))
  have inj (h : flag = true) := (of_decide_eq_true h).2
  have no (h : flag = false) : Within pcoCost (A (pub ks)) 0 := by
    by_cases e : p = 0
    · subst p; exact checks _
    · exact (single _ fun i => Bool.false_ne_true (h.symm.trans (decide_eq_true ⟨e,i⟩))).2.1
  simpa only [flag, decide_eq_true_eq, compile, pub] using!
    joint_real P ks dummy (A (pub ks)) cap q flag (queries _) inj no

/-- The same user and challenge caps, one ordinary base IND tester, and
one joint charge per direct G query or plaintext check on each path. -/
theorem point_bound (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (cap q p t : ℕ) (dummy : M) (A : Attack u PK M S C R)
    (queries : ∀ pk, Within jointCost (A pk) q) (checks : ∀ pk, Within pcoCost (A pk) p)
    (single : SingleOnDuplicates A) :
    ∃ (B : Lemma2.BaseTest u PK M C) (ok : probFailure (Lemma2.experiment P cap B) = 0),
      searchAdvantage (runROM (owPCA (st P) u cap A)) ≤
        4 * advantage (Lemma2.experiment P cap B) ok + (cap:ℝ)/Fintype.card M +
        saltCost u cap q t (Fintype.card M) (Fintype.card S) + distinctCost P u q p := by
  obtain ⟨B,ok,h⟩ := public_reduction P total u cap dummy (compile P A)
  exact ⟨B,ok,(combined_hop P cap q p dummy A queries checks single).trans
    (add_le_add (h.trans (add_le_add le_rfl (dummy_bound P cap q t dummy A queries single))) le_rfl)⟩

end
end Frodo.Security.GHS.Theorem7

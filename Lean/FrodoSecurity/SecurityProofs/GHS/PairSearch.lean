import SecurityProofs.GHS.PairDefs
import SecurityProofs.GHS.MatchProbe
import SecurityProofs.GHS.Swap

/-! Simulate the OW adversary on lists with no match. At the first
match use a privately generated secret if selected, and otherwise
stop. The two public tests give twice the recovery probability on
a selected match. This compensates for the fair choice of owner. -/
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

def onList (P : STU.Base PK SK C M R) (dummy : M) (A : Attack u PK M S C R)
    (ys : Fin (u-1) → PK × SK) (b : Bool) : Attack u PK M S C R := fun pk =>
  if Pair.clear pk ys then A pk else
    match Pair.pick pk ys b with
    | some (i,sk) => probeMatch P dummy pk i sk
    | none => pure (0,dummy)

def tieBreak (P : STU.Base PK SK C M R) (dummy : M) (A : Attack u PK M S C R)
    (ys : Fin (u-1) → PK × SK) : Attack u PK M S C R :=
  fun pk => draw (uniform Bool) (fun b => onList P dummy A ys b pk)

/-- Every position after the first gets one independent auxiliary key. -/
def paired (P : STU.Base PK SK C M R) (dummy : M) (A : Attack u PK M S C R) :
    Attack u PK M S C R :=
  fun pk => draw (STEventTrace.keys P.keygen (u-1)) (fun ys => tieBreak P dummy A ys pk)

theorem paired_budget (P : STU.Base PK SK C M R) (dummy : M) (A : Attack u PK M S C R)
    (q : ℕ) (hq : 0 < q) (queries : ∀ pk, Within jointCost (A pk) q) (pk : Fin u → PK) :
    Within jointCost (paired P dummy A pk) q := by
  apply draw_budget _ (fun _ => rfl)
  intro ys
  apply draw_budget _ (fun _ => rfl)
  intro b
  unfold onList
  split
  · exact queries pk
  · split
    · exact (probe_cost _ _ _ _ _).mono hq
    · trivial

/-- The contribution before the IND reduction. Subtract the overlap
probability in the dummy-message experiment. -/
def contribution (P : STU.Base PK SK C M R) (cap : ℕ) (ks : Fin u → PK × SK) (dummy : M)
    (a : OracleComp (Source u PK M S C R) (Fin u × M)) :=
  score P cap ks a + hit P cap ks dummy true a - hit P cap ks dummy false a

def realScore (P : STU.Base PK SK C M R) (cap : ℕ) (ks : Fin u → PK × SK)
    (A : Attack u PK M S C R) : ℝ :=
  (probOutput (close ∅ (play P true ks (A (pub ks)) (Hist.empty (limit:=cap)))) true).toReal

private theorem one_guess (u cap q t m s : ℕ) [NeZero u] (hc : 0 < cap) (hq : 0 < q)
    (hm : 0 < m) : 1 / (m:ℝ) ≤ saltCost u cap q t m s := by
  unfold saltCost
  refine le_add_of_le_of_nonneg ?_ (by positivity)
  by_cases ht : t = 0
  · subst t
    simp only [Nat.cast_zero, mul_zero, zero_div, zero_add, pow_zero, div_one,
      Nat.choose_one_right]
    have hu := Nat.pos_of_ne_zero (NeZero.ne u)
    exact (div_le_self (by norm_num) (by exact_mod_cast hm)).trans
      (one_le_mul_of_one_le_of_one_le (by exact_mod_cast hu) (by exact_mod_cast hc))
  · refine le_add_of_le_of_nonneg (div_le_div_of_nonneg_right ?_ (by positivity)) (by positivity)
    exact one_le_mul_of_one_le_of_one_le (by exact_mod_cast hq)
      (by exact_mod_cast Nat.pos_of_ne_zero ht)

private theorem no_match (P : STU.Base PK SK C M R) (cap q t : ℕ) (ks : Fin u → PK × SK)
    (inj : Function.Injective (pub ks)) (dummy : M) (A : Attack u PK M S C R)
    (queries : Within jointCost (A (pub ks)) q) (value : ℝ)
    (hop : value ≤ score P cap ks (A (pub ks)) +
      hit P cap ks dummy true (A (pub ks)) + (q:ℝ) * (keyLoss P ks).toReal) :
    value - (q:ℝ) * (keyLoss P ks).toReal -
        saltCost u cap q t (Fintype.card M) (Fintype.card S) ≤
      contribution P cap ks dummy (A (pub ks)) := by
  have k : hit P cap ks dummy false (A (pub ks)) ≤
      saltCost u cap q t (Fintype.card M) (Fintype.card S) :=
    online_bound P (pub ks) inj dummy (compile P A (pub ks)) cap q 0 t
      (compile_cost P _ _ q queries)
  unfold contribution
  exact sub_le_sub (sub_le_iff_le_add.mpr hop) k

private theorem stopped_match (P : STU.Base PK SK C M R) (cap : ℕ) (hc : 0 < cap)
    (ks : Fin u → PK × SK) (dummy : M) (A : Attack u PK M S C R)
    (ys : Fin (u-1) → PK × SK) (b : Bool) (stop : ¬ Pair.clear (pub ks) ys) :
    Pair.paid (pub ks) ys b (Theorem8.Duplicate.win P) 0 -
        1 / (Fintype.card M:ℝ) ≤
      contribution P cap ks dummy (onList P dummy A ys b (pub ks)) := by
  simp only [Pair.paid, onList, ite_eq_right stop, contribution]
  cases e : Pair.pick (pub ks) ys b with
  | none =>
    have zero : hit (S:=S) P cap ks dummy false (pure (0,dummy)) = 0 :=
      online_single P (pub ks) dummy (compileAt P (pub ks)
        (pure (0,dummy) : OracleComp (Source u PK M S C R) _)) cap trivial trivial
    rw [zero]
    exact sub_le_sub (add_nonneg ENNReal.toReal_nonneg ENNReal.toReal_nonneg) (by positivity)
  | some z =>
    obtain ⟨i,sk⟩ := z
    simp only [sub_zero, two_mul]
    exact sub_le_sub (add_le_add (probe_score P cap hc ks dummy i sk) (probe_hit P cap hc ks dummy i sk))
      (probe_dummy P cap hc ks dummy i sk)

/-- Pointwise comparison. The two terms associated with the stopping
event cancel after exchanging the two iid keys and averaging over b. -/
theorem paired_score_step (P : STU.Base PK SK C M R) (cap q t : ℕ) (hc : 0 < cap) (hq : 0 < q)
    (ks : Fin u → PK × SK) (dummy : M) (A : Attack u PK M S C R)
    (queries : Within jointCost (A (pub ks)) q) (value : ℝ) (one : value ≤ 1)
    (hop : Function.Injective (pub ks) → value ≤ score P cap ks (A (pub ks)) +
      hit P cap ks dummy true (A (pub ks)) + (q:ℝ) * (keyLoss P ks).toReal)
    (ys : Fin (u-1) → PK × SK) (b : Bool) :
    value - (q:ℝ) * (keyLoss P ks).toReal -
        saltCost u cap q t (Fintype.card M) (Fintype.card S) +
        Pair.paid (pub ks) ys b (Theorem8.Duplicate.win P) 0 ≤
      contribution P cap ks dummy (onList P dummy A ys b (pub ks)) +
        (if Pair.clear (pub ks) ys then 0 else 1 - (q:ℝ) * (keyLoss P ks).toReal) := by
  by_cases h : Pair.clear (pub ks) ys
  · simp only [Pair.paid, onList, ite_eq_left h, add_zero]
    have inj := Pair.clear_inj _ _ h
    exact no_match P cap q t ks inj dummy A queries value (hop inj)
  rw [ite_eq_right h]
  have cost := one_guess u cap q t (Fintype.card M) (Fintype.card S) hc hq Fintype.card_pos
  have paid := stopped_match P cap hc ks dummy A ys b h
  linarith only [one, cost, paid]

private theorem contribution_draw {X : Type} [Fintype X] (P : STU.Base PK SK C M R)
    (cap : ℕ) (ks : Fin u → PK × SK) (dummy : M)
    (d : ProbComp X) (f : X → OracleComp (Source u PK M S C R) (Fin u × M)) :
    contribution P cap ks dummy (draw d f) = expect d (fun x =>
      contribution P cap ks dummy (f x)) := by
  simp only [contribution, score_draw, hit_draw, expect, mul_add, mul_sub,
    Finset.sum_add_distrib, Finset.sum_sub_distrib]

private theorem mean_bit (f : Bool → ℝ) : expect (uniform Bool) f = (f true + f false)/2 := by
  letI := STChallenge.finiteSampler Bool
  change expect ($ᵗ Bool) f = _
  simp [expect, Fintype.sum_bool, probOutput_uniformOfFintype]
  ring

theorem contribution_paired (P : STU.Base PK SK C M R) (cap : ℕ) (ks : Fin u → PK × SK)
    (dummy : M) (A : Attack u PK M S C R) :
    contribution P cap ks dummy (paired P dummy A (pub ks)) =
      expect (STEventTrace.keys P.keygen (u-1)) (fun ys =>
        (contribution P cap ks dummy (onList P dummy A ys true (pub ks)) +
         contribution P cap ks dummy (onList P dummy A ys false (pub ks))) / 2) := by
  simp only [paired, tieBreak, contribution_draw, mean_bit]

end
end Frodo.Security.GHS.Theorem7

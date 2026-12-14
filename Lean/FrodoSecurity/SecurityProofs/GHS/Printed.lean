import SecurityProofs.GHS.PaperBudget
import SecurityProofs.GHS.Extraction
import Mathlib.Data.Nat.Choose.Cast

/-! Published GHS Theorem 8, pp. 28–29, in the finite classical ROM.
The theorem bounds direct G and H calls of the CCA participant. We also
give an explicit joint bound on G and plaintext checks of the OW solver.
A separate corollary keeps this joint cap fixed. -/
namespace Frodo.Security.GHS.Theorem8
open Games OracleComp USimulation
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 1000000

variable {PK SK C M S R K : Type} {u : ℕ} [NeZero u]
  [Fintype PK] [Fintype SK] [Fintype C] [Fintype M] [Fintype S] [Fintype R] [Fintype K]
  [DecidableEq PK] [DecidableEq C] [DecidableEq M] [DecidableEq S] [DecidableEq R]
  [Nonempty PK] [Nonempty M] [Nonempty S] [Nonempty R] [Nonempty K]
  [SelectableType K] [SelectableType R]
  [∀ j, SelectableType ((STU.Oracles (PK × M) S C R K).range j)]

/-- Every finite attack tree has a uniform decapsulation bound. Private
coin queries have finite response sets even at adaptively chosen sizes. -/
private theorem finite_decaps (A : Attack u PK M S C R K) :
    ∃ qD, ∀ p, Within UQueryExtraction.dCost (A p) qD := by
  have bound (a : OracleComp (Source u PK M S C R K) Bool) :
      ∃ n, Within UQueryExtraction.dCost a n := by
    induction a using OracleComp.inductionOn with
    | pure | failure => exact ⟨0, trivial⟩
    | query_bind i x k ih =>
      choose n hn using ih
      letI : Fintype ((Source u PK M S C R K).range i) := by
        rcases i with (j | (⟨⟩ | ⟨⟩)) | (⟨⟩ | ⟨⟩)
        · exact inferInstanceAs (Fintype (Fin (j+1)))
        · exact inferInstanceAs (Fintype R)
        · exact inferInstanceAs (Fintype K)
        · exact inferInstanceAs (Fintype ((C × S) × K))
        · exact inferInstanceAs (Fintype (Option K))
      refine ⟨Finset.univ.sup n + UQueryExtraction.dCost i, Nat.le_add_left _ _, fun y => ?_⟩
      rw [Nat.add_sub_cancel]
      exact (hn y).mono (Finset.le_sup (Finset.mem_univ y))
  choose n hn using fun p => bound (A p)
  exact ⟨Finset.univ.sup n, fun p => (hn p).mono (Finset.le_sup (Finset.mem_univ p))⟩

/-- Specialize the bounded extractor to the cutoff used in the list proof.
Here the weaker linear correctness estimate suffices. -/
theorem collision_control (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (cap q qD : ℕ) (hc : 0 < cap) (dummy : M) (A : Attack u PK M S C R K)
    (queries : ∀ p, Within (UQueryExtraction.gCost + UQueryExtraction.fCost) (A p) q)
    (hd : ∀ p, Within UQueryExtraction.dCost (A p) qD)
    (ok : probFailure (runROM (indCCA (kem P) u cap A)) = 0) :
    ∃ B : Theorem7.Attack u PK M S C R,
      (∀ p, Within (STEventTrace.hashCost + pcoCost) (B p) q) ∧
      2 * advantage (runROM (indCCA (kem P) u cap A)) ok ≤
        searchAdvantage (runROM (owPCA (Theorem7.st P) u cap B)) +
        (q:ℝ)/Fintype.card M + (u:ℝ)*cap*(STSecret.oneKeyFailure P total).toReal +
        replay u cap qD (Fintype.card M) (Fintype.card S) + delta P total u +
        1/(Fintype.card M:ℝ) := by
  let t := Fintype.card M * u.choose 2
  have budget := extractor_budget P cap t dummy A
  refine ⟨extractor P cap t dummy A, fun p => budget.joint p q (queries p), ?_⟩
  have h := extraction P total cap q qD t hc dummy A
    (fun p => (separate (A p) q (queries p)).2) hd ok
  have nonneg : 0 ≤ delta P total u := ENNReal.toReal_nonneg
  have tail : residual P u t ≤ 1 / (Fintype.card M:ℝ) := residual_cutoff P u
  exact h.trans (add_le_add ((add_le_add (add_le_add le_rfl
    (Survival.batch_le_worst P total u cap)) le_rfl).trans (le_add_of_nonneg_right nonneg)) tail)

/-- The printed inequality with explicit resource accounting. An OW
execution uses at most solverLimit public G queries and checks combined.
The caller can bound the private key-generation cost via trials_bound. -/
theorem printed_with_budget (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (cap q qD : ℕ) (hc : 0 < cap) (A : Attack u PK M S C R K)
    (queries : ∀ p, Within (UQueryExtraction.gCost + UQueryExtraction.fCost) (A p) q)
    (hd : ∀ p, Within UQueryExtraction.dCost (A p) qD)
    (ok : probFailure (runROM (indCCA (kem P) u cap A)) = 0) :
    ∃ B : Theorem7.Attack u PK M S C R,
      (∀ p, Within (STEventTrace.hashCost + pcoCost) (B p)
        (solverLimit u cap q qD (Fintype.card M) (Fintype.card S)
          (STSecret.oneKeyFailure P total).toReal)) ∧
      advantage (runROM (indCCA (kem P) u cap A)) ok ≤
        (u:ℝ) * cap * ((cap:ℝ) - 1) / ((Fintype.card M:ℝ)*Fintype.card S) +
        (q:ℝ)/Fintype.card M + searchAdvantage (runROM (owPCA (Theorem7.st P) u cap B)) +
        delta P total u := by
  let dummy := Classical.arbitrary M
  obtain ⟨B, cost, h⟩ := collision_control P total cap q qD hc dummy A queries hd ok
  let r := shortfall u cap q qD (Fintype.card M) (Fintype.card S) (STSecret.oneKeyFailure P total).toReal
  let t := min ((Fintype.card M - 1) / 2) ⌈(Fintype.card M:ℝ)*r⌉₊
  have cover : (Fintype.card M - 1)/2 ≤ t ∨ r ≤ (t:ℝ)/Fintype.card M + 2*0 := by
    rcases le_total ((Fintype.card M - 1)/2) ⌈(Fintype.card M:ℝ)*r⌉₊ with hle | hle
    · exact Or.inl (min_eq_left hle).ge
    · right
      have pos : 0 < (Fintype.card M:ℝ) := by exact_mod_cast Fintype.card_pos
      rw [mul_zero,add_zero,le_div_iff₀ pos,mul_comm]
      unfold t
      rw [min_eq_right hle]
      exact Nat.le_ceil _
  obtain ⟨D, hd', result⟩ := with_list P total cap q qD t hc dummy _ 0
    (bias_le_half _ ok) le_rfl B cost h cover
  refine ⟨D, hd', ?_⟩
  rw [add_zero, Nat.cast_choose_two, show 2*(u:ℝ)*(cap*((cap:ℝ)-1)/2) =
    (u:ℝ)*cap*((cap:ℝ)-1) by ring] at result
  exact result

/-- Published GHS Theorem 8, security clause. No hypothesis about the
number of decapsulations, public-key uniqueness or error amplification
is needed. The multi-user correctness bound may be any valid upper bound. -/
theorem printed (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (cap q : ℕ) (hc : 0 < cap) (δ : ℝ) (correct : delta P total u ≤ δ)
    (A : Attack u PK M S C R K)
    (queries : ∀ p, Within (UQueryExtraction.gCost + UQueryExtraction.fCost) (A p) q)
    (ok : probFailure (runROM (indCCA (kem P) u cap A)) = 0) :
    ∃ B : Theorem7.Attack u PK M S C R,
      advantage (runROM (indCCA (kem P) u cap A)) ok ≤
        (u:ℝ) * cap * ((cap:ℝ) - 1) / ((Fintype.card M:ℝ)*Fintype.card S) +
        (q:ℝ)/Fintype.card M + searchAdvantage (runROM (owPCA (Theorem7.st P) u cap B)) + δ := by
  obtain ⟨qD, hd⟩ := finite_decaps A
  obtain ⟨B, _, h⟩ := printed_with_budget P total cap q qD hc A queries hd ok
  exact ⟨B, h.trans (add_le_add le_rfl correct)⟩

/-- A sufficient numerical condition for the printed right side with
at most q combined queries on both sides of the reduction. -/
theorem printed_same_budget (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (cap q qD : ℕ) (hc : 0 < cap) (A : Attack u PK M S C R K)
    (queries : ∀ p, Within (UQueryExtraction.gCost + UQueryExtraction.fCost) (A p) q)
    (hd : ∀ p, Within UQueryExtraction.dCost (A p) qD)
    (ok : probFailure (runROM (indCCA (kem P) u cap A)) = 0)
    (room : (u:ℝ)*cap*Fintype.card M*(STSecret.oneKeyFailure P total).toReal +
        ((cap:ℝ)*qD - 3*(u:ℝ)*cap.choose 2) / Fintype.card S ≤ 2*(q:ℝ)) :
    ∃ B : Theorem7.Attack u PK M S C R,
      (∀ p, Within (STEventTrace.hashCost + pcoCost) (B p) q) ∧
      advantage (runROM (indCCA (kem P) u cap A)) ok ≤
        (u:ℝ) * cap * ((cap:ℝ) - 1) / ((Fintype.card M:ℝ)*Fintype.card S) +
        (q:ℝ)/Fintype.card M + searchAdvantage (runROM (owPCA (Theorem7.st P) u cap B)) +
        delta P total u := by
  obtain ⟨D, cost, h⟩ := printed_with_budget P total cap q qD hc A queries hd ok
  refine ⟨D, ?_, h⟩
  have mpos : 0 < (Fintype.card M:ℝ) := by exact_mod_cast Fintype.card_pos
  intro p
  apply (cost p).mono
  apply le_of_eq
  apply solverLimit_eq
  unfold shortfall
  rw [mul_sub, mul_add, ← div_div, mul_div_assoc', mul_div_cancel₀ _ mpos.ne',
    mul_div_cancel₀ _ mpos.ne']
  linarith only [room]

/-- If the OW solver must also meet the original joint budget q, the
positive part here is the only additional term needed by this proof. -/
theorem fixed_budget (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (cap q qD : ℕ) (hc : 0 < cap) (A : Attack u PK M S C R K)
    (queries : ∀ p, Within (UQueryExtraction.gCost + UQueryExtraction.fCost) (A p) q)
    (hd : ∀ p, Within UQueryExtraction.dCost (A p) qD)
    (ok : probFailure (runROM (indCCA (kem P) u cap A)) = 0) :
    ∃ B : Theorem7.Attack u PK M S C R,
      (∀ p, Within (STEventTrace.hashCost + pcoCost) (B p) q) ∧
      advantage (runROM (indCCA (kem P) u cap A)) ok ≤
        (u:ℝ) * cap * ((cap:ℝ) - 1) / ((Fintype.card M:ℝ)*Fintype.card S) +
        (q:ℝ)/Fintype.card M + searchAdvantage (runROM (owPCA (Theorem7.st P) u cap B)) +
        delta P total u +
        max 0 (shortfall u cap q qD (Fintype.card M) (Fintype.card S)
          (STSecret.oneKeyFailure P total).toReal - (q:ℝ)/Fintype.card M) / 2 := by
  let dummy := Classical.arbitrary M
  obtain ⟨B, cost, h⟩ := collision_control P total cap q qD hc dummy A queries hd ok
  let r := shortfall u cap q qD (Fintype.card M) (Fintype.card S) (STSecret.oneKeyFailure P total).toReal
  let e := max 0 (r - (q:ℝ)/Fintype.card M) / 2
  have he : 0 ≤ e := div_nonneg (le_max_left _ _) (by norm_num)
  have cover : r ≤ (q:ℝ)/Fintype.card M + 2*e := by
    unfold e
    linarith only [le_max_right (0:ℝ) (r - (q:ℝ)/Fintype.card M)]
  obtain ⟨D, hd', result⟩ := with_list P total cap q qD q hc dummy _ e
    (bias_le_half _ ok) he B cost h (Or.inr cover)
  rw [max_self] at hd'
  refine ⟨D, hd', ?_⟩
  rw [Nat.cast_choose_two, show 2*(u:ℝ)*(cap*((cap:ℝ)-1)/2) =
    (u:ℝ)*cap*((cap:ℝ)-1) by ring] at result
  exact result

end
end Frodo.Security.GHS.Theorem8

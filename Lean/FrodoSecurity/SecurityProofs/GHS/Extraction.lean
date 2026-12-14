import SecurityProofs.GHS.DuplicateGame
import SecurityProofs.GHS.FairSolver
import SecurityProofs.GHS.Blind
import SecurityProofs.GHS.ExtractionCost

/-! GHS Theorem 8 with one plaintext check per direct H query. The
correctness charge accounts for adaptive selection from the whole array
of challenges. The number of additional KeyGen draws is capped by t. -/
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

/-- A query bound can be chosen separately for each public-key list.
Both individual bounds and the combined bound transfer. -/
structure Preserves (A : Attack u PK M S C R K) (B : Theorem7.Attack u PK M S C R) : Prop where
  hash : ∀ p q, Within UQueryExtraction.gCost (A p) q → Within STEventTrace.hashCost (B p) q
  checks : ∀ p q, Within UQueryExtraction.fCost (A p) q → Within pcoCost (B p) q
  joint : ∀ p q, Within (UQueryExtraction.gCost + UQueryExtraction.fCost) (A p) q →
    Within (STEventTrace.hashCost + pcoCost) (B p) q

def extractor (P : STU.Base PK SK C M R) (cap t : ℕ) (dummy : M) (A : Attack u PK M S C R K) :
    Theorem7.Attack u PK M S C R :=
  Duplicate.improve P dummy t (Extract.solver cap dummy (skip A))

theorem extractor_budget (P : STU.Base PK SK C M R) (cap t : ℕ) (dummy : M)
    (A : Attack u PK M S C R K) : Preserves A (extractor P cap t dummy A) := by
  have cost (w : ((ℕ ⊕ Unit) ⊕ (Unit ⊕ Unit)) → ℕ)
      (coins : ∀ n, w (.inl (.inl n)) = 0) (chal : w (.inr (.inl ())) = 0)
      (p : Fin u → PK) (q : ℕ) (h : Within (Extract.charge w) (A p) q) :
      Within w (extractor P cap t dummy A p) q :=
    Duplicate.improve_budget P dummy t _ w coins chal p q
      (Extract.budget cap dummy (skip A) w coins chal p q (skip_budget A p _ _ h))
  constructor
  · simpa only [Extract.charge_g] using cost STEventTrace.hashCost (fun _ => rfl) rfl
  · simpa only [Extract.charge_pco] using cost pcoCost (fun _ => rfl) rfl
  · intro p q h
    apply cost _ (fun _ => rfl) rfl
    rw [Extract.charge_joint]
    exact h

/-- With t = 0 one may simply charge the probability of duplicate keys. -/
def residual (P : STU.Base PK SK C M R) (u t : ℕ) : ℝ :=
  min (keyCollision P u) ((u.choose 2:ℝ) / ((t:ℝ) + 1))

/-- On distinct public keys an accepted candidate suffices if all challenges
are correct. On duplicate lists, only one fresh decryption has to work.
These are disjoint contributions to the same batch error. -/
theorem extraction (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (cap qH qD t : ℕ) (hc : 0 < cap) (dummy : M) (A : Attack u PK M S C R K)
    (hf : ∀ p, Within UQueryExtraction.fCost (A p) qH)
    (hd : ∀ p, Within UQueryExtraction.dCost (A p) qD)
    (ok : probFailure (runROM (indCCA (kem P) u cap A)) = 0) :
    2 * advantage (runROM (indCCA (kem P) u cap A)) ok ≤
      searchAdvantage (runROM (owPCA (Theorem7.st P) u cap (extractor P cap t dummy A))) +
      (qH:ℝ)/Fintype.card M + Survival.batch P total u cap +
      replay u cap qD (Fintype.card M) (Fintype.card S) + residual P u t := by
  have h := skip_batch P total cap qH qD dummy A hf hd ok
  unfold extractor residual
  rw [min_def]
  split
  · have mono := Duplicate.improve_skip_mono P total cap hc dummy t A
    exact h.trans (add_le_add (add_le_add (add_le_add (add_le_add mono le_rfl)
      (Survival.distinct_le S P total u cap)) le_rfl) le_rfl)
  · have gain := Duplicate.improve_disjoint P total cap hc dummy t A (Survival.risk S P cap)
      (Survival.risk_dominates S P cap hc)
    have errors := Survival.disjoint S P total u cap
    unfold Survival.repeated at errors
    linarith only [h, gain, errors]

/-- Applying Theorem 7 to this extractor uses qH plaintext checks,
independently of the correctness error and the message-space size. -/
theorem extraction_to_indCPA (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (cap qG qH qD t threshold : ℕ) (hc : 0 < cap) (dummy : M) (A : Attack u PK M S C R K)
    (hg : ∀ p, Within UQueryExtraction.gCost (A p) qG)
    (hf : ∀ p, Within UQueryExtraction.fCost (A p) qH)
    (hd : ∀ p, Within UQueryExtraction.dCost (A p) qD)
    (ok : probFailure (runROM (indCCA (kem P) u cap A)) = 0) :
    ∃ (D : Lemma2.BaseTest u PK M C) (legal : probFailure (Lemma2.experiment P cap D) = 0),
      2 * advantage (runROM (indCCA (kem P) u cap A)) ok ≤
        Lemma2.correctedBound u cap qG qH threshold (Fintype.card M) (Fintype.card S)
          (STSecret.oneKeyFailure P total).toReal
          (2 * advantage (Lemma2.experiment P cap D) legal)
          (2 * advantage (Lemma2.experiment P cap D) legal) +
        (qH:ℝ)/Fintype.card M + Survival.batch P total u cap +
        replay u cap qD (Fintype.card M) (Fintype.card S) + residual P u t := by
  have budget := extractor_budget P cap t dummy A
  obtain ⟨D, legal, bound⟩ := Theorem7.exists_base_adversary P total cap qG qH threshold dummy
    (extractor P cap t dummy A) (fun p => budget.hash p qG (hg p))
      (fun p => budget.checks p qH (hf p))
  refine ⟨D, legal, (extraction P total cap qH qD t hc dummy A hf hd ok).trans ?_⟩
  exact add_le_add_left (add_le_add_left (add_le_add_left (add_le_add_left bound _) _) _) _

/-- Use half the weight for a fixed answer after c challenges to user zero.
This recovers the paper's coefficient of one on OW-PCA success. -/
def combined (P : STU.Base PK SK C M R) (cap t : ℕ) (dummy : M) (A : Attack u PK M S C R K) :
    Theorem7.Attack u PK M S C R :=
  mix (extractor P cap t dummy A) (Blind.solver cap dummy)

theorem combined_budget (P : STU.Base PK SK C M R) (cap t : ℕ) (dummy : M)
    (A : Attack u PK M S C R K) : Preserves A (combined P cap t dummy A) := by
  have e := extractor_budget P cap t dummy A
  have cost (w : ((ℕ ⊕ Unit) ⊕ (Unit ⊕ Unit)) → ℕ)
      (coins : ∀ n, w (.inl (.inl n)) = 0) (chal : w (.inr (.inl ())) = 0)
      (p : Fin u → PK) (q : ℕ) (h : Within w (extractor P cap t dummy A p) q) :
      Within w (combined P cap t dummy A p) q :=
    mix_budget _ _ w coins p q h ((Blind.budget w chal cap dummy p).mono (Nat.zero_le q))
  constructor
  · exact fun p q h => cost _ (fun _ => rfl) rfl p q (e.hash p q h)
  · exact fun p q h => cost _ (fun _ => rfl) rfl p q (e.checks p q h)
  · exact fun p q h => cost _ (fun _ => rfl) rfl p q (e.joint p q h)

theorem combined_game (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (cap t : ℕ) (dummy : M) (A : Attack u PK M S C R K) :
    searchAdvantage (runROM (owPCA (Theorem7.st P) u cap (combined P cap t dummy A))) =
    (searchAdvantage (runROM (owPCA (Theorem7.st P) u cap (extractor P cap t dummy A))) +
      (1 - (1 - (1:ℝ)/Fintype.card M)^cap)) / 2 := by
  refine (mix_game P cap (extractor P cap t dummy A) (Blind.solver cap dummy)).trans ?_
  exact congrArg (fun z =>
    (searchAdvantage (runROM (owPCA (Theorem7.st P) u cap (extractor P cap t dummy A))) + z) / 2)
    (Blind.game (u:=u) (S:=S) P total cap dummy)

/-- The printed inequality with an explicit nonnegative correction.
The criterion in correction_eq_zero_iff depends only on scheme parameters
and budgets. The solver never needs a list of plaintext guesses. -/
theorem repaired (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (cap q qH qD t : ℕ) (hc : 0 < cap) (dummy : M) (A : Attack u PK M S C R K)
    (queries : ∀ p, Within (UQueryExtraction.gCost + UQueryExtraction.fCost) (A p) q)
    (hf : ∀ p, Within UQueryExtraction.fCost (A p) qH)
    (hd : ∀ p, Within UQueryExtraction.dCost (A p) qD)
    (ok : probFailure (runROM (indCCA (kem P) u cap A)) = 0) :
    ∃ B : Theorem7.Attack u PK M S C R,
      Preserves A B ∧ (∀ p, Within (STEventTrace.hashCost + pcoCost) (B p) q) ∧
      (∀ p, Within pcoCost (B p) qH) ∧
      advantage (runROM (indCCA (kem P) u cap A)) ok ≤
        2 * (u:ℝ) * cap.choose 2 / ((Fintype.card M:ℝ)*Fintype.card S) +
        (q:ℝ)/Fintype.card M + searchAdvantage (runROM (owPCA (Theorem7.st P) u cap B)) +
        delta P total u + correction u cap q qH qD (Fintype.card M) (Fintype.card S)
          (Survival.batch P total u cap) (residual P u t) (delta P total u) := by
  have budget := combined_budget P cap t dummy A
  exact ⟨combined P cap t dummy A, budget, fun p => budget.joint p q (queries p),
    fun p => budget.checks p qH (hf p),
    corrected_ineq (extraction P total cap qH qD t hc dummy A hf hd ok)
      (combined_game P total cap t dummy A)⟩

/-- A universal cutoff with expected work bounded by Duplicate.trials_bound. -/
theorem residual_cutoff (P : STU.Base PK SK C M R) (u : ℕ) :
    residual P u (Fintype.card M * u.choose 2) ≤ 1/(Fintype.card M:ℝ) := by
  apply le_trans (min_le_right _ _)
  have hm : 0 < Fintype.card M := Fintype.card_pos
  rw [div_le_div_iff₀ (by positivity) (by positivity), one_mul, Nat.cast_mul, mul_comm]
  exact le_add_of_nonneg_right zero_le_one

private theorem blind_le (cap m : ℕ) (hc : 0 < cap) (hm : 0 < m) :
    1 / (m:ℝ) ≤ 1 - (1 - 1 / (m:ℝ)) ^ cap := by
  have lo : 0 ≤ 1 - 1 / (m:ℝ) :=
    sub_nonneg.mpr ((div_le_self (by norm_num) (by exact_mod_cast hm)))
  rw [le_sub_comm]
  simpa only [pow_one] using pow_le_pow_of_le_one lo (sub_le_self _ (by positivity))
    (show 1 ≤ cap from hc)

/-- When the earlier-decapsulation cost fits in the hash and birthday terms,
the sole change to the printed right side is the batch error divided by two.
With sufficiently dispersed public keys one can take t = 0. -/
theorem batch_bound (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (cap q qD t : ℕ) (hc : 0 < cap) (dummy : M) (A : Attack u PK M S C R K)
    (queries : ∀ p, Within (UQueryExtraction.gCost + UQueryExtraction.fCost) (A p) q)
    (hd : ∀ p, Within UQueryExtraction.dCost (A p) qD)
    (ok : probFailure (runROM (indCCA (kem P) u cap A)) = 0)
    (keys : residual P u t ≤ 1 / (Fintype.card M:ℝ))
    (early : cap * qD ≤ q * Fintype.card S + 3 * u * cap.choose 2) :
    advantage (runROM (indCCA (kem P) u cap A)) ok ≤
      2 * (u:ℝ) * cap.choose 2 / ((Fintype.card M:ℝ)*Fintype.card S) +
      (q:ℝ)/Fintype.card M +
      searchAdvantage (runROM (owPCA (Theorem7.st P) u cap (combined P cap t dummy A))) +
      Survival.batch P total u cap / 2 := by
  have h := extraction P total cap q qD t hc dummy A
    (fun p => (separate (A p) q (queries p)).2) hd ok
  have mixLaw := combined_game P total cap t dummy A
  have rescue := keys.trans (blind_le cap (Fintype.card M) hc Fintype.card_pos)
  have hs : (0:ℝ) < Fintype.card S := by exact_mod_cast Fintype.card_pos
  have limit : (cap:ℝ)*qD ≤ (q:ℝ)*Fintype.card S + 3*(u:ℝ)*cap.choose 2 :=
    by exact_mod_cast early
  have le := div_le_div_of_nonneg_right limit
    (show 0 ≤ (Fintype.card M:ℝ)*Fintype.card S by positivity)
  rw [add_div, mul_div_mul_right _ _ hs.ne'] at le
  unfold replay at h
  simp only [div_eq_mul_inv] at h le ⊢
  linarith only [h, le, mixLaw, rescue]

/-- Sufficient conditions for the published bound with the original
separate and joint query caps. -/
theorem printed_of_batch (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (cap q qD t : ℕ) (hc : 0 < cap) (dummy : M) (A : Attack u PK M S C R K)
    (queries : ∀ p, Within (UQueryExtraction.gCost + UQueryExtraction.fCost) (A p) q)
    (hd : ∀ p, Within UQueryExtraction.dCost (A p) qD)
    (ok : probFailure (runROM (indCCA (kem P) u cap A)) = 0)
    (keys : residual P u t ≤ 1 / (Fintype.card M:ℝ))
    (early : cap * qD ≤ q * Fintype.card S + 3 * u * cap.choose 2)
    (correct : Survival.batch P total u cap ≤ 2 * delta P total u) :
    ∃ B : Theorem7.Attack u PK M S C R, Preserves A B ∧
      advantage (runROM (indCCA (kem P) u cap A)) ok ≤
        2 * (u:ℝ) * cap.choose 2 / ((Fintype.card M:ℝ)*Fintype.card S) +
        (q:ℝ)/Fintype.card M + searchAdvantage (runROM (owPCA (Theorem7.st P) u cap B)) +
        delta P total u := by
  refine ⟨combined P cap t dummy A, combined_budget P cap t dummy A,
    (batch_bound P total cap q qD t hc dummy A queries hd ok keys early).trans ?_⟩
  exact add_le_add le_rfl (by linarith only [correct])

end
end Frodo.Security.GHS.Theorem8

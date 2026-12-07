import SecurityProofs.AppendixC.Lemma2Parameters
import SecurityProofs.AppendixC.STSecretHop
import SecurityProofs.AppendixC.STEventTrace
import SecurityProofs.AppendixC.STEventIND
import SecurityProofs.AppendixC.STDummyBranch
import SecurityProofs.AppendixC.STSearchTotal
import SecurityProofs.AppendixC.STBaseINDCache

/-! Appendix C, Lemma 2 with plaintext checks. The source search experiment is
Figure 6 on the salted transform of Figure 7. The two base IND adversaries
test message recovery and a first overlap with a hidden hash address. -/
namespace Frodo.Security.Lemma2
open Games OracleSpec OracleComp STCoinReplace USimulation
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false

variable {PK SK C M S R K : Type}
  [Fintype PK] [Fintype SK] [Fintype C] [Fintype M] [Fintype S] [Fintype R] [Fintype K]
  [DecidableEq C] [DecidableEq M] [DecidableEq S] [DecidableEq R]
  [Nonempty M] [Nonempty S] [Nonempty R] [Nonempty K] [SelectableType R] [SelectableType K]
  [∀ j, SelectableType ((STU.Oracles M S C R K).range j)]

/-- For any finite base scheme and arbitrary adaptive Figure 6 participant,
the two IND games plus the displayed guessing, collision, and correctness
terms bound the participant's success. Only key generation must be total. -/
private theorem auxiliary_bound (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (u cap qG qP t : ℕ) (dummy : M)
    (A : (Fin u → PK) → OracleComp (Full u M S C R) (Fin u × M))
    (hg : ∀ pk, Within STEventTrace.hashCost (A pk) qG)
    (hp : ∀ pk, Within USimulation.pcoCost (A pk) qP) :
    searchAdvantage (runROM (Games.owPCA (STU.st (K:=K) P) u cap (fun pk => STSecret.withG (A pk)))) ≤
      correctedBound u cap qG qP t (Fintype.card M) (Fintype.card S) (STSecret.oneKeyFailure P total).toReal
        (indAdvantage (runROM (Games.indCPA (basePKE P) u cap (STSearchTotal.toBase P cap A dummy)))
          (STSearchTotal.legal P total u cap A dummy))
        (indAdvantage (runROM (Games.indCPA (basePKE P) u cap (STEventIND.reduction P cap dummy A)))
          (STEventIND.reduction_legal P total u cap dummy A)) := by
  have check := STSecret.figure6_check_le (K:=K) P total u cap qG qP A hg hp
  have search := STSearchTotal.to_base_ind P total u cap A dummy
  have event := STEventIND.event_to_ind P u cap dummy A (STEventIND.reduction_legal P total u cap dummy A)
  have chance := STDummyTrace.branch_bound P u cap dummy A qG qP t hg hp
  rw [STEventTrace.touch_eq_real P u cap dummy A] at search
  change _ ≤ _ + _ + searchAdvantage (runROM (STEventIND.branch P u cap dummy true A)) at search
  have bound := check.trans (add_le_add_left
    (search.trans (add_le_add_right (event.trans (add_le_add_right chance _)) _)) _)
  exact bound.trans_eq (by unfold correctedBound; ac_rfl)

abbrev Attacker (u : ℕ) (PK M S C R : Type) :=
  (Fin u → PK) → OracleComp (Full u M S C R) (Fin u × M)

abbrev BaseTest (u : ℕ) (PK M C : Type) :=
  (Fin u → PK) → STChallenge.INDComp STBaseIND.Trivial u M C Bool

/-- Test whether the search adversary's guess matches a private challenge. -/
def winTest (P : STU.Base PK SK C M R) (cap : ℕ) (A : Attacker u PK M S C R) (dummy : M) :
    BaseTest u PK M C := STBaseIND.internalize (STSearchTotal.toBase P cap A dummy)

/-- Test whether the adversary reaches a hidden address in the shared G table. -/
def hitTest (P : STU.Base PK SK C M R) (cap : ℕ) (A : Attacker u PK M S C R) (dummy : M) :
    BaseTest u PK M C := STBaseIND.internalize (STEventIND.reduction P cap dummy A)

def experiment (P : STU.Base PK SK C M R) (cap : ℕ) (B : BaseTest u PK M C) :=
  runROM (Games.indCPA (STBaseIND.plain P) u cap B)

theorem winTest_total (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (cap : ℕ) (A : Attacker u PK M S C R) (d : M) :
    probFailure (experiment P cap (winTest P cap A d)) = 0 := by
  unfold experiment winTest
  rw [← STBaseIND.internalize_indCPA]
  exact STSearchTotal.legal P total u cap A d

theorem hitTest_total (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (cap : ℕ) (A : Attacker u PK M S C R) (d : M) :
    probFailure (experiment P cap (hitTest P cap A d)) = 0 := by
  unfold experiment hitTest
  rw [← STBaseIND.internalize_indCPA]
  exact STEventIND.reduction_legal P total u cap d A

/-- Corrected Lemma 2 for the actual Figure 6 search game and two explicit
ordinary base IND-CPA adversaries. Both privately simulate the random oracle. -/
theorem owPCA_le (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (u cap qG qP t : ℕ) (dummy : M) (A : Attacker u PK M S C R)
    (hg : ∀ pk, Within STEventTrace.hashCost (A pk) qG)
    (hp : ∀ pk, Within USimulation.pcoCost (A pk) qP) :
    searchAdvantage (runROM (Games.owPCA (STU.st (K:=K) P) u cap (fun pk => STSecret.withG (A pk)))) ≤
      correctedBound u cap qG qP t (Fintype.card M) (Fintype.card S) (STSecret.oneKeyFailure P total).toReal
        (indAdvantage (experiment P cap (winTest P cap A dummy)) (winTest_total P total cap A dummy))
        (indAdvantage (experiment P cap (hitTest P cap A dummy)) (hitTest_total P total cap A dummy)) := by
  have aux := auxiliary_bound (K:=K) P total u cap qG qP t dummy A hg hp
  unfold Games.indAdvantage at aux ⊢
  unfold experiment winTest hitTest
  rw [← STBaseIND.internalize_indCPA, ← STBaseIND.internalize_indCPA]
  exact aux

/-- In the one-user, one-challenge game each additional plaintext check
contributes one candidate to the guessing bound. Both salt terms vanish. -/
theorem owPCA_one_challenge (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (qG qP : ℕ) (dummy : M) (A : Attacker 1 PK M S C R)
    (hg : ∀ pk, Within STEventTrace.hashCost (A pk) qG)
    (hp : ∀ pk, Within USimulation.pcoCost (A pk) qP) :
    searchAdvantage (runROM (Games.owPCA (STU.st (K:=K) P) 1 1 (fun pk => STSecret.withG (A pk)))) ≤
      indAdvantage (experiment P 1 (winTest P 1 A dummy)) (winTest_total P total 1 A dummy) +
      indAdvantage (experiment P 1 (hitTest P 1 A dummy)) (hitTest_total P total 1 A dummy) +
      ((1 + qG + qP : ℕ) : ℝ) / Fintype.card M +
      if qP = 0 then 0 else ((qG + qP + 1 : ℕ) : ℝ) * (STSecret.oneKeyFailure P total).toReal := by
  simpa only [correctedBound_one_challenge] using owPCA_le (K:=K) P total 1 1 qG qP 1 dummy A hg hp

/-- One-adversary form. The witness is one of the two explicit distinguishers,
selected by which has the larger normalized IND advantage. -/
theorem exists_base_adversary (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (u cap qG qP t : ℕ) (dummy : M) (A : Attacker u PK M S C R)
    (hg : ∀ pk, Within STEventTrace.hashCost (A pk) qG)
    (hp : ∀ pk, Within USimulation.pcoCost (A pk) qP) :
    ∃ (B : BaseTest u PK M C) (legal : probFailure (experiment P cap B) = 0),
      searchAdvantage (runROM (Games.owPCA (STU.st (K:=K) P) u cap (fun pk => STSecret.withG (A pk)))) ≤
        correctedBound u cap qG qP t (Fintype.card M) (Fintype.card S) (STSecret.oneKeyFailure P total).toReal
          (indAdvantage (experiment P cap B) legal) (indAdvantage (experiment P cap B) legal) := by
  have both := owPCA_le (K:=K) P total u cap qG qP t dummy A hg hp
  let w := winTest_total P total cap A dummy
  let h := hitTest_total P total cap A dummy
  rcases le_total (indAdvantage _ w) (indAdvantage _ h) with hw | hh
  · refine ⟨hitTest P cap A dummy, h, both.trans ?_⟩
    unfold correctedBound
    gcongr
  · refine ⟨winTest P cap A dummy, w, both.trans ?_⟩
    unfold correctedBound
    gcongr

end
end Frodo.Security.Lemma2

import SecurityProofs.AppendixC.Lemma2Corrected
import Batteries.Tactic.OpenPrivate

/-! Keep the sign of the two left-or-right gaps in corrected Lemma 2.
Both tests guess the sampled bit using the same rule for every setup. -/
namespace Frodo.Security.NoiseSigned
open Games OracleSpec OracleComp STCoinReplace USimulation Lemma2 STChallenge STSearchTotal
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 1000000

/-- Normalized IND score before taking the absolute value. -/
def signed (g : ProbComp Bool) : ℝ := 2 * ((probOutput g true).toReal - 1/2)

/-- A complete uniform-bit game measures the difference of its two branches. -/
theorem bit_exact (G : Bool → ProbComp Bool) (complete : probFailure (bitGame G) = 0) :
    Games.searchAdvantage (G true) = signed (bitGame G) + Games.searchAdvantage (G false) := by
  classical
  have both := complete
  simp [bitGame, bind_pure_comp, Function.comp_def, Games.uniform, probFailure_bind_eq_sum_fintype,
    Fintype.sum_bool, probOutput_uniformSelectFinset, probFailure_map] at both
  have leftOK : probFailure (G false) = 0 := both.2
  have left := sum_probOutput_eq_one (G false) leftOK
  simp only [Fintype.sum_bool] at left
  have tot := congrArg ENNReal.toReal left
  rw [ENNReal.toReal_add probOutput_ne_top probOutput_ne_top, ENNReal.toReal_one] at tot
  have win : (probOutput (bitGame G) true).toReal =
      ((probOutput (G true) true).toReal + (probOutput (G false) false).toReal) / 2 := by
    simp [bitGame, Games.uniform, probOutput_bind_eq_sum_fintype, Fintype.sum_bool,
      probOutput_uniformSelectFinset, probOutput_pure, probOutput_map_eq_sum_fintype_ite]
    rw [ENNReal.toReal_add (ENNReal.mul_ne_top (by norm_num) probOutput_ne_top)
      (ENNReal.mul_ne_top (by norm_num) probOutput_ne_top)]
    simp only [ENNReal.toReal_mul, ENNReal.toReal_inv, ENNReal.toReal_ofNat]
    ring
  unfold signed Games.searchAdvantage
  rw [win]
  linarith

section search
open private salted base_eq closed_guess branch_search branch_accepted from SecurityProofs.AppendixC.STSearchTotal
variable {PK SK C M S R : Type} [DecidableEq M] [DecidableEq S] [DecidableEq C]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [SelectableType R] [Fintype R]

private theorem search_signed (P : STU.Base PK SK C M R) (hk : probFailure P.keygen = 0) (u cap : ℕ)
    (A : (Fin u → PK) → OracleComp (Full u M S C R) (Fin u × M)) (dummy : M) :
    Games.searchAdvantage (runROM (Games.owPCA (scheme P S false) u cap
      (fun pub => STFigure6.embed (compile P pub (A pub))))) ≤
      signed (runROM (Games.indCPA (basePKE P) u cap (STSearchTotal.toBase P cap A dummy))) + (cap:ℝ)/Fintype.card M +
        (probOutput (UChallenge.touch (marked P u cap A)) true).toReal := by
  let Q := scheme P S true
  let T := fun pub => compile P pub (A pub)
  let F := fun b => runROM (guess Q u cap (salted P cap A dummy) b)
  have closed : runROM (Games.indCPA (basePKE P) u cap (STSearchTotal.toBase P cap A dummy)) = bitGame F := by
    rw [← base_eq]
    exact closed_guess ..
  have bit := bit_exact F (closed ▸ legal P hk u cap A dummy)
  have acc (b : Bool) : Games.searchAdvantage (F b) =
      Games.searchAdvantage (runROM (STChallenge.branch (cap:=cap) Q T dummy b)) := by
    unfold Games.searchAdvantage
    apply congrArg ENNReal.toReal
    rw [← branch_search]
    exact branch_accepted Q (STChallenge.reduction (cap:=cap) dummy T) b
  rw [acc,acc] at bit
  have real : Games.searchAdvantage (runROM (STChallenge.branch (cap:=cap) Q T dummy true)) =
      Games.searchAdvantage (runROM (Games.owPCA Q u cap (fun pub => STFigure6.embed (T pub)))) := by
    rw [STFigure6.figure6_game Q T dummy]
    exact congrArg ENNReal.toReal (STOnline.real_online Q T dummy true)
  rw [real] at bit
  have db := STChallenge.dummy_bound (cap:=cap) Q T dummy
  change Games.searchAdvantage _ ≤ _ at db
  have gap := coin_gap P u cap A
  dsimp only at gap
  have hs := (abs_le.mp gap).2
  change Games.searchAdvantage _ - Games.searchAdvantage (runROM (Games.owPCA Q u cap
    (fun pub => STFigure6.embed (T pub)))) ≤ _ at hs
  rw [← closed] at bit
  linarith

end search

variable {PK SK C M S R K : Type}
  [Fintype PK] [Fintype SK] [Fintype C] [Fintype M] [Fintype S] [Fintype R] [Fintype K]
  [DecidableEq C] [DecidableEq M] [DecidableEq S] [DecidableEq R]
  [Nonempty M] [Nonempty S] [Nonempty R] [Nonempty K] [SelectableType R] [SelectableType K]
  [∀ j, SelectableType ((STU.Oracles M S C R K).range j)]

/-- Both Figure 6 tests have a fixed orientation. Their signed normalized
winning probabilities bound recovery before averaging over any shared setup. -/
theorem owPCA_le_signed (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (u cap qG qP t : ℕ) (dummy : M)
    (A : (Fin u → PK) → OracleComp (Full u M S C R) (Fin u × M))
    (hg : ∀ pk, Within STEventTrace.hashCost (A pk) qG)
    (hp : ∀ pk, Within USimulation.pcoCost (A pk) qP) :
    searchAdvantage (runROM (Games.owPCA (STU.st (K:=K) P) u cap (fun pk => STSecret.withG (A pk)))) ≤
      correctedBound u cap qG qP t (Fintype.card M) (Fintype.card S) (STSecret.oneKeyFailure P total).toReal
        (signed (Lemma2.experiment P cap (Lemma2.winTest P cap A dummy)))
        (signed (Lemma2.experiment P cap (Lemma2.hitTest P cap A dummy))) := by
  have check := STSecret.figure6_check_le (K:=K) P total u cap qG qP A hg hp
  have search := search_signed P total u cap A dummy
  have eqGame := STEventIND.closed_indCPA P u cap dummy A
  have event := (bit_exact _ (eqGame ▸ STEventIND.reduction_legal P total u cap dummy A)).le
  rw [← eqGame] at event
  have chance := STDummyTrace.branch_bound P u cap dummy A qG qP t hg hp
  rw [STEventTrace.touch_eq_real P u cap dummy A] at search
  change _ ≤ _ + _ + searchAdvantage (runROM (STEventIND.branch P u cap dummy true A)) at search
  have bound := check.trans (add_le_add_left
    (search.trans (add_le_add_right (event.trans (add_le_add_right chance _)) _)) _)
  simp only [Lemma2.experiment,Lemma2.winTest,Lemma2.hitTest,← STBaseIND.internalize_indCPA]
  exact bound.trans_eq (by unfold correctedBound; ac_rfl)

end
end Frodo.Security.NoiseSigned

import SecurityProofs.GHS.Public
import SecurityProofs.GHS.LazySolver

/-! Close the simultaneous extraction experiment in the ordinary, point-
query OW-PCA game. The public-key list and G are supplied by the game. -/
namespace Frodo.Security.GHS.Extract
open Games OracleComp UChallenge UChallengeGame USimulation UCCAAverage DeferredSampling
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false

variable {PK SK C M S R K : Type} {u : ℕ} [NeZero u]
  [Fintype PK] [Fintype SK] [Fintype C] [Fintype M] [Fintype S] [Fintype R] [Fintype K]
  [DecidableEq PK] [DecidableEq C] [DecidableEq M] [DecidableEq S]
  [Nonempty M] [Nonempty S] [Nonempty R] [Nonempty K] [SelectableType K]

def solver (cap : ℕ) (dummy : M) (A : Theorem8.Attack u PK M S C R K) :
    Theorem7.Attack u PK M S C R :=
  fun p => lazyBody ∅ p dummy (A p) (Hist.empty (limit:=cap)) []

/-- Transfer any combination of weights on direct G reads and plaintext checks. -/
theorem budget (cap : ℕ) (dummy : M) (A : Theorem8.Attack u PK M S C R K)
    (w : ((ℕ ⊕ Unit) ⊕ (Unit ⊕ Unit)) → ℕ)
    (coins : ∀ n, w (.inl (.inl n)) = 0) (chal : w (.inr (.inl ())) = 0)
    (p : Fin u → PK) (q : ℕ) (h : Within (charge w) (A p) q) :
    Within w (solver cap dummy A p) q :=
  lazyBody_budget w coins chal ∅ p dummy (A p) (Hist.empty (limit:=cap)) [] q h

private theorem atKeys (P : STU.Base PK SK C M R) (ks : Fin u → PK × SK)
    (g : M × S → PK → R) (cap : ℕ) (dummy : M) (A : Theorem8.Attack u PK M S C R K) :
    (probOutput (fixed g (STSecret.play (tagged P) true ks
      (Theorem7.encode (solver cap dummy A) (pub ks)) (Hist.empty (limit:=cap)))) true).toReal =
      score P g ks cap dummy A := by
  unfold Theorem7.encode solver
  refine (lazy_fixed P g ks dummy (A (pub ks)) (Hist.empty (limit:=cap)) []
    (Hist.empty (limit:=cap))).trans ?_
  apply congrArg mean
  funext T
  have law := body_fixed P g ks T dummy (A (pub ks)) (Hist.empty (limit:=cap)) []
  simp only [visible, messages, Hist.empty, List.map_nil, List.filter_nil] at law
  erw [law]
  apply congrArg ENNReal.toReal
  rw [probOutput_bind_eq_tsum, probEvent_eq_tsum_ite]
  apply tsum_congr
  intro z
  simp [probOutput_pure, mul_ite, Hist.empty]

theorem game [DecidableEq R] [SelectableType R] (P : STU.Base PK SK C M R)
    (cap : ℕ) (dummy : M) (A : Theorem8.Attack u PK M S C R K) :
    searchAdvantage (runROM (owPCA (Theorem7.st P) u cap (solver cap dummy A))) =
      mean (fun g => expect (STEventTrace.keys P.keygen u) (fun ks => score P g ks cap dummy A)) := by
  let : SelectableType (PK → R) := STChallenge.finiteSampler _
  refine (Theorem7.game_law P cap (solver cap dummy A)).trans ?_
  refine (MixedROM.runROM_as_mean
    (STSecret.game (tagged P) true u cap (Theorem7.encode (solver cap dummy A))) true).trans ?_
  apply congrArg mean
  funext g
  simp only [STSecret.game, STEventTrace.lift_keys, UQueryExtraction.fixed_draw, bind_mass]
  apply congrArg (expect (STEventTrace.keys P.keygen u))
  funext ks
  exact atKeys P ks g cap dummy A

end
end Frodo.Security.GHS.Extract

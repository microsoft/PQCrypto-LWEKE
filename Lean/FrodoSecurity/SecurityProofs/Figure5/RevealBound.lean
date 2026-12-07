import SecurityProofs.Figure5.RevealOW
import SecurityProofs.Figure5.PublicCCA

/-! The one-user, one-challenge Figure 5 participant can make adaptive raw
G₂ and final-hash queries after seeing the challenge. The G₂ reveal charges
an ordinary one-challenge base IND-CPA game. -/
namespace Frodo.Security.Figure5Reveal
open OracleComp OracleSpec Games Figure5Public Figure5Split USimulation
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
variable {PK SK C M S D R K SS Z : Type}
  [DecidableEq M] [DecidableEq C] [DecidableEq S] [DecidableEq SS]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [Fintype Z] [Nonempty Z]
  [Fintype D] [Nonempty D] [SelectableType D] [Fintype R] [Nonempty R] [SelectableType R]
  [Fintype K] [Nonempty K] [SelectableType K] [Fintype SS] [Nonempty SS] [SelectableType SS]
  [SelectableType (R × K)]

/-- The G₂ factor pays for guessing a query slot in the plaintext extractor.
Each ordinary final-hash read also pays for guessing the hidden pre-key. -/
theorem indCCA_to_indCPA {qG : ℕ} [NeZero qG] (P : ExplicitPKE PK SK C M R)
    (total : probFailure P.keygen = 0) (w : Wire PK C M S D K Z) (inj : Function.Injective w.key)
    (decode : Bits → Option M) (left : ∀ m, decode (w.msg m) = some m) (dummy : M)
    (A : ChallengeObserver PK C S R K SS) (qF : ℕ)
    (hg : ∀ pk ct z, Within gCost (A pk ct z) qG) (hf : ∀ pk ct z, Within cost (A pk ct z) qF)
    (legal : probFailure (runROM (indCCA (saltedFO P w) 1 1 (participant A))) = 0) :
    let B := attack (q:=qG) w decode dummy A
    indAdvantage (runROM (indCCA (saltedFO P w) 1 1 (participant A))) legal ≤
      (qG:ℝ) * (indAdvantage (runROM (indCPA (STBaseIND.plain (STU.ofFrodo P)) 1 1
        (Figure5RevealIND.adversary dummy B))) (Figure5RevealIND.complete P total dummy B) +
        1 / (Fintype.card M : ℝ)) + (qF:ℝ) / Fintype.card K := by
  dsimp only
  apply (indCCA_one_challenge P w inj A qF hf legal).trans
  apply add_le_add_left
  apply (to_recover P w decode left dummy A hg).trans
  exact mul_le_mul_of_nonneg_left (Figure5RevealIND.to_indCPA P total dummy _) (by positivity)

end
end Frodo.Security.Figure5Reveal

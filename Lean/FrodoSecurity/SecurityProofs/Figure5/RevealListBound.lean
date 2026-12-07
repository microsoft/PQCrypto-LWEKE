import SecurityProofs.Figure5.RevealList
import SecurityProofs.Figure5.RevealListIND
import SecurityProofs.Figure5.PublicCCA

/-! The challenge-first Figure 5 participant with adaptive public G₂/F
queries reduces to a single ordinary base IND-CPA advantage. -/
namespace Frodo.Security.Figure5RevealList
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

/-- The ordinary IND adversary tests its chosen message against all decoded
public G₂ inputs. When the challenger encrypts the dummy message, at most
qG independent guesses hit that chosen message. -/
theorem indCCA_to_indCPA (P : ExplicitPKE PK SK C M R)
    (total : probFailure P.keygen = 0) (w : Wire PK C M S D K Z) (inj : Function.Injective w.key)
    (decode : Bits → Option M) (left : ∀ m, decode (w.msg m) = some m) (dummy : M)
    (A : ChallengeObserver PK C S R K SS) (qG qF : ℕ)
    (hg : ∀ pk ct z, Within Figure5Reveal.gCost (A pk ct z) qG)
    (hf : ∀ pk ct z, Within cost (A pk ct z) qF)
    (legal : probFailure (runROM (indCCA (saltedFO P w) 1 1 (participant A))) = 0) :
    let B := attack w decode A
    indAdvantage (runROM (indCCA (saltedFO P w) 1 1 (participant A))) legal ≤
      indAdvantage (runROM (indCPA (STBaseIND.plain (STU.ofFrodo P)) 1 1
        (Figure5RevealListIND.adversary dummy qG B))) (Figure5RevealListIND.complete P total dummy qG B) +
        (qG:ℝ) / Fintype.card M + (qF:ℝ) / Fintype.card K := by
  dsimp only
  apply (indCCA_one_challenge P w inj A qF hf legal).trans
  apply add_le_add_left
  exact (to_list_recover P w decode left A qG hg).trans (Figure5RevealListIND.to_indCPA P total dummy qG _)

end
end Frodo.Security.Figure5RevealList

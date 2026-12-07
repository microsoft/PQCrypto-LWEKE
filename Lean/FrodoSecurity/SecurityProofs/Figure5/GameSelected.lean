import SecurityProofs.Figure5.GameBound
import SecurityProofs.Figure5.GameSelectedROM

/-! Only the hash returned by decapsulation needs to enter the final-hash
overlap event, although the Figure 5 algorithm computes both candidates. -/
namespace Frodo.Security.Figure5Game
open Games OracleSpec OracleComp
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {PK SK C M R D K SS Salt S : Type}
  [DecidableEq C] [DecidableEq Salt] [Fintype M] [Nonempty M] [Fintype Salt] [Nonempty Salt]
  [Fintype S] [Nonempty S] [Fintype SS] [Nonempty SS]
  [SelectableType D] [SelectableType (R×K)] [SelectableType SS]

/-- Stop on a repeated challenge hash address or a match between a challenge
address and an ordinary address. A legal decapsulation contributes only the
input for the key it returns, according to the actual re-encryption test.
All unrestricted public F queries still count. -/
def selectedOverlap (P : ExplicitPKE PK SK C M R) (w : Wire PK C M Salt D K S)
    (u cap : ℕ) (A : Attack u PK D R K SS C Salt) : ProbComp Bool :=
  overlapWith P w (Figure5GameSelected.selectedDec P w) u cap A

variable [Fintype D] [Fintype (R×K)] [Nonempty D] [Nonempty (R×K)]

theorem indCCA_to_selected_overlap (P : ExplicitPKE PK SK C M R) (w : Wire PK C M Salt D K S)
    (u cap : ℕ) (A : Attack u PK D R K SS C Salt)
    (ok : probFailure (runROM (indCCA (saltedFO P w) u cap A)) = 0) :
    indAdvantage (runROM (indCCA (saltedFO P w) u cap A)) ok ≤
      (probOutput (selectedOverlap P w u cap A) true).toReal := by
  let actual := runROM (indCCA (saltedFO P w) u cap A)
  let chosen := runROM (indCCA (withDecap P w (Figure5GameSelected.selectedDec P w)) u cap A)
  have law := Figure5GameSelected.indCCA_law P w u cap A
  change (evalDist actual).run = (evalDist chosen).run at law
  have sameAbort : probFailure actual = probFailure chosen := congrArg (fun (d : PMF (Option Bool)) => d none) law
  have sameWin : probOutput actual true = probOutput chosen true := congrArg (fun (d : PMF (Option Bool)) => d (some true)) law
  have complete : probFailure chosen = 0 := sameAbort.symm.trans ok
  have h := indCCA_to_overlapWith P w (Figure5GameSelected.selectedDec P w) u cap A complete
  rw [Games.indAdvantage_eq] at h ⊢
  change 2 * |(probOutput chosen true).toReal - 1/2| ≤ _ at h
  change 2 * |(probOutput actual true).toReal - 1/2| ≤ _
  rw [sameWin]
  exact h

end
end Frodo.Security.Figure5Game

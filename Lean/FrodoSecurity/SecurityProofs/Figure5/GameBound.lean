import SecurityProofs.Figure5.GameScore
import SecurityProofs.Figure5.GameStage

/-! Direct security game hop for the three-oracle SFO of Figure 5. -/
namespace Frodo.Security.Figure5Game
open Games OracleSpec OracleComp
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {PK SK C M R D K SS Salt S : Type}
  [DecidableEq C] [DecidableEq Salt] [Fintype M] [Nonempty M] [Fintype Salt] [Nonempty Salt]
  [Fintype S] [Nonempty S] [Fintype SS] [Nonempty SS]
  [SelectableType D] [SelectableType (R×K)] [SelectableType SS]

/-- Stopped experiment for a specified decapsulation implementation. -/
def overlapWith (P : ExplicitPKE PK SK C M R) (w : Wire PK C M Salt D K S) (decap : Decap PK SK C Salt S D R K SS)
    (u cap : ℕ) (A : Attack u PK D R K SS C Salt) : ProbComp Bool :=
  UChallenge.touch (Figure5GameStage.labelStage (markedWith P w decap u cap A))

theorem indCCA_to_overlapWith (P : ExplicitPKE PK SK C M R) (w : Wire PK C M Salt D K S) (decap : Decap PK SK C Salt S D R K SS)
    (u cap : ℕ) (A : Attack u PK D R K SS C Salt)
    (ok : probFailure (runROM (indCCA (withDecap P w decap) u cap A)) = 0) :
    indAdvantage (runROM (indCCA (withDecap P w decap) u cap A)) ok ≤
      (probOutput (overlapWith P w decap u cap A) true).toReal := by
  rw [normalizedWith]
  let p := markedWith P w decap u cap A
  have step (b : Bool) :
      runROM (restore b p) = runROM (Figure5GameHybrid.faithful b (Figure5GameStage.labelStage p)) :=
    (Figure5GameROM.stage_correct (restore b p)).symm.trans
      (congrArg runROM (Figure5GameStage.restore_stage b p))
  change |(probOutput (runROM (restore false p)) true).toReal -
         (probOutput (runROM (restore true p)) true).toReal| ≤ _
  rw [step false,step true]
  exact Figure5GameHybrid.gap _

/-- Run the literal Figure 5 program up to the first repeated challenge
F address or the first overlap of a challenge F address with an ordinary
F call. Ordinary calls include the adversary's queries and both candidate
hashes in decapsulation. The shared G₁ and G₂ tables answer real queries
throughout this stopped experiment. -/
def overlap (P : ExplicitPKE PK SK C M R) (w : Wire PK C M Salt D K S)
    (u cap : ℕ) (A : Attack u PK D R K SS C Salt) : ProbComp Bool :=
  UChallenge.touch (Figure5GameStage.labelStage (marked P w u cap A))

/-- The normalized multiuser IND-CCA advantage of the exact Figure 5 KEM is
at most its final-hash first-overlap probability. This game hop permits
arbitrary input wires and adaptive public bitstring queries. -/
theorem indCCA_to_overlap (P : ExplicitPKE PK SK C M R) (w : Wire PK C M Salt D K S)
    (u cap : ℕ) (A : Attack u PK D R K SS C Salt)
    (ok : probFailure (runROM (indCCA (saltedFO P w) u cap A)) = 0) :
    indAdvantage (runROM (indCCA (saltedFO P w) u cap A)) ok ≤
      (probOutput (overlap P w u cap A) true).toReal :=
  indCCA_to_overlapWith P w (sfoDecAt P w) u cap A ok

end
end Frodo.Security.Figure5Game

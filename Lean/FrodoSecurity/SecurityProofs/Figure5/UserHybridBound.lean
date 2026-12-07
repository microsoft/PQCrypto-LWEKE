import SecurityProofs.Figure5.UserHybridGame
import SecurityProofs.Figure5.Algebraic

/-! Application to the original salted transform and the paper's normalized
multi-user IND-CCA advantage. The only completeness premise concerns the
source Figure 4 experiment. -/
namespace Frodo.Security.Figure5UserHybrid
open Games OracleComp OracleSpec
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {PK SK C M S D R K Z SS : Type} [DecidableEq C] [DecidableEq S]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [Fintype Z] [Nonempty Z]
  [Fintype SS] [Nonempty SS]

/-- The constant branch programs are exactly the restored marked programs
used elsewhere in the Figure 5 security proof, before any scoring. -/
theorem game_restore (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (u cap : ℕ) (b : Bool) (A : Figure5Game.Attack u PK D R K SS C S) :
    game (saltedFO P w) u cap (fun _ => b) A =
      Figure5Game.restore b (Figure5Game.marked P w u cap A) := by
  simp only [game,run_play,Figure5Game.marked,Figure5Game.markedWith,
    Figure5Game.restore_bind,Figure5Game.restore_pure,Figure5Game.restore_lift,
    Figure5Game.recover_playWith]
  rfl

variable [(hashSpec D R K SS).DecidableEq]
  [∀ i, Fintype ((hashSpec D R K SS).range i)] [∀ i, Nonempty ((hashSpec D R K SS).range i)]
  [∀ i, SelectableType ((hashSpec D R K SS).range i)]

/-- For u receivers and any per-user cap, the original normalized advantage
is at most the sum of u raw gaps for explicit one-user receivers at that cap. -/
theorem normalized (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (u cap : ℕ) (A : Figure5Game.Attack u PK D R K SS C S)
    (ok : probFailure (runROM (indCCA (saltedFO (SS:=SS) P w) u cap A)) = 0) :
    indAdvantage (runROM (indCCA (saltedFO (SS:=SS) P w) u cap A)) ok ≤
      ∑ j : Fin u,
        |(probOutput (runROM (Figure5Game.restore false (Figure5Game.marked P w 1 cap
          (reduction (saltedFO P w) cap j A)))) true).toReal -
         (probOutput (runROM (Figure5Game.restore true (Figure5Game.marked P w 1 cap
          (reduction (saltedFO P w) cap j A)))) true).toReal| := by
  rw [Figure5Game.normalized P w u cap A ok]
  simpa only [game_restore] using raw_bound (saltedFO P w) u cap A

end
end Frodo.Security.Figure5UserHybrid

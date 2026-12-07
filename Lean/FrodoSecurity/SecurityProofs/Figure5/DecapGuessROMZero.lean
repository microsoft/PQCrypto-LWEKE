import SecurityProofs.Figure5.DecapGuessROMGame
import SecurityProofs.Figure5.DecapGuessLaw

/-! With no explicit G₂ reads, the reveal monitor cannot succeed, even
if the adversary makes arbitrarily many legitimate decapsulation calls. -/
namespace Frodo.Security.Figure5DecapGuessROMGame
open Games OracleComp OracleSpec Figure5DecapGuess Figure5DecapPatch DeferredSampling
open Figure5Public (addr)
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {PK SK C M S D R K Z SS : Type}
  [DecidableEq C] [DecidableEq S] [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [Fintype Z] [Nonempty Z]
  [Fintype SS] [Nonempty SS] [Fintype D] [Nonempty D] [Fintype R] [Nonempty R] [Fintype K] [Nonempty K]
  [SelectableType D] [SelectableType (R×K)] [SelectableType SS]

open private fixed_hit from SecurityProofs.Figure5.DecapGuessROMGame

theorem exposed_zero (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (pk : PK) (sk : SK) (fb : Z) (m : M) (s : S) (A : After D R K SS C S)
    (budget : ∀ ct z, USimulation.Within gCost (A ct z) 0) :
    probOutput (runROM (exposed P w pk sk fb m s A)) true = 0 := by
  let Q := exposed P w pk sk fb m s A
  have none (T : Tables D R K SS) : probOutput (fixedTable T Q) true = 0 := by
    simp only [Q, exposed, fixed_bind]
    rw [fixed_g1, pure_bind, fixed_g2, pure_bind]
    simp only [Figure5DecapGuessROMGame.fixed_draw, fixed_hit, probOutput_bind_eq_tsum]
    apply tsum_eq_zero_iff.mpr
    intro z
    have hz := reveal_zero P w T pk sk (T.G₁ (w.pk pk)) fb
      (logged ((P.encrypt pk m (T.G₂ (addr w m s (T.G₁ (w.pk pk)))).1), s))
      (addr w m s (T.G₁ (w.pk pk)))
      (A ((P.encrypt pk m (T.G₂ (addr w m s (T.G₁ (w.pk pk)))).1), s) z) (budget _ z)
    rw [hz, mul_zero]
  apply (ENNReal.toReal_eq_toReal_iff' probOutput_ne_top ENNReal.zero_ne_top).mp
  change (probOutput (runROM Q) true).toReal = _
  rw [Figure5DecapGuessROM.average Q (Figure5DecapGuessROM.support Q) (fun _ h => h) true]
  simp only [none,ENNReal.toReal_zero,mean_const]

end
end Frodo.Security.Figure5DecapGuessROMGame

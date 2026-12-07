import SecurityProofs.Figure5.SimDecHop
import Batteries.Tactic.OpenPrivate

/-! The actual one-challenge Figure 5 G₂ exposure is bounded by the
public simulator exposure and two explicit audit games. All three use
the honest keypair, message, salt, independent challenge word and shared
classical random oracles of the original exposure experiment. -/
namespace Frodo.Security.Figure5SimDec
open Games OracleComp OracleSpec Figure5DecapGuess Figure5DecapGuessCCA
open DeferredSampling JointROM
open UCCAAverage (mean_add)
open Figure5Public (addr)
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 1400000
variable {PK SK C M S D R K Z SS X Y : Type} [DecidableEq C] [DecidableEq S] [DecidableEq M]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [Fintype Z] [Nonempty Z]
  [Fintype D] [Nonempty D] [Fintype R] [Nonempty R] [Fintype K] [Nonempty K]
  [Fintype SS] [Nonempty SS] [SelectableType D] [SelectableType (R×K)] [SelectableType SS]
  [SelectableType R] [SelectableType K]
abbrev H (D R K SS : Type) := hashSpec D R K SS
local instance fin (i : HashIndex) : Fintype ((H D R K SS).range i) := by
  cases i <;> dsimp [H,hashSpec,OracleSpec.range] <;> infer_instance
local instance ne (i : HashIndex) : Nonempty ((H D R K SS).range i) := by
  cases i <;> dsimp [H,hashSpec,OracleSpec.range] <;> infer_instance

open private ROMExt.covered ROMExt.reachable ROMExt.covered_mean from SecurityProofs.Shared.ROMExt
open private Figure5DecapGuessROM.atTable Figure5DecapGuessROM.asTables from SecurityProofs.Figure5.DecapGuessROM
open private Figure5DecapGuessROMGame.fixed_hit Figure5DecapGuessROMGame.postHit from SecurityProofs.Figure5.DecapGuessROMGame

private theorem real_iff (p r b c : ProbComp Bool) :
    mass p ≤ mass r + mass b + mass c ↔ Pr p ≤ Pr r + Pr b + Pr c := by
  rw [← ENNReal.toReal_le_toReal probOutput_ne_top
    (ENNReal.add_ne_top.mpr ⟨ENNReal.add_ne_top.mpr ⟨probOutput_ne_top,probOutput_ne_top⟩,probOutput_ne_top⟩)]
  simp only [ENNReal.toReal_add probOutput_ne_top probOutput_ne_top,ENNReal.toReal_add
    (ENNReal.add_ne_top.mpr ⟨probOutput_ne_top,probOutput_ne_top⟩) probOutput_ne_top,mass,Pr]

private theorem rom_three (p r b c : Open D R K SS Bool)
    (ok : ∀ T : Games.Tables D R K SS, mass (fixedTable T p) ≤
      mass (fixedTable T r) + mass (fixedTable T b) + mass (fixedTable T c)) :
    mass (runROM p) ≤ mass (runROM r) + mass (runROM b) + mass (runROM c) := by
  let sc : ROMExt.Cover (H D R K SS) := fun i => ROMExt.reachable p.run i ∪
    ROMExt.reachable r.run i ∪ ROMExt.reachable b.run i ∪ ROMExt.reachable c.run i
  have hp : ROMExt.covered sc p := fun i a mem => by simp [sc,mem]
  have hr : ROMExt.covered sc r := fun i a mem => by simp [sc,mem]
  have hb : ROMExt.covered sc b := fun i a mem => by simp [sc,mem]
  have hc : ROMExt.covered sc c := fun i a mem => by simp [sc,mem]
  apply (real_iff ..).mpr
  change (mass (close ∅ p)).toReal ≤ (mass (close ∅ r)).toReal + (mass (close ∅ b)).toReal + (mass (close ∅ c)).toReal
  unfold mass
  rw [ROMExt.covered_mean p sc hp,ROMExt.covered_mean r sc hr,ROMExt.covered_mean b sc hb,ROMExt.covered_mean c sc hc,
    ← mean_add,← mean_add]
  apply mean_le; intro T
  simp only [Figure5DecapGuessROM.atTable]
  exact (real_iff ..).mp (ok _)

/-- Advantage loss of replacing every adaptive postchallenge decapsulation
reply before the attacker's target G₂ read in the normalized security proof. -/
theorem reveal_hop (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (decode : List Bool → Option M)
    (left : ∀ m, decode (w.msg m) = some m) (A : Observer PK D R K SS C S) :
    Pr (setup P S Z >>= fun v => runROM
      (Figure5DecapGuessROMGame.exposed P w v.1.1 v.1.2 v.2.1 v.2.2.1 v.2.2.2 (A v.1.1))) ≤
      Pr (Figure5SimReveal.game P w (observer P w decode A)) +
        Pr (auditGame P w decode A (listedTest P w)) + Pr (auditGame P w decode A (unlistedTest P w)) := by
  apply (real_iff ..).mp
  unfold Figure5SimReveal.game auditGame
  apply draw_three
  rintro ⟨⟨pk,sk⟩,fb,m,s⟩
  apply rom_three; intro T
  simp only [Figure5DecapGuessROMGame.exposed,Figure5SimReveal.exposed,auditRound,
    fixed_bind]
  repeat' first | rw [fixed_g1] | rw [fixed_g2] | rw [pure_bind]
  simp only [show fixedTable T (liftM (uniform SS)) = uniform SS from UChallengeGame.unif_forward _ _]
  apply draw_three (uniform SS); intro z
  rw [Figure5DecapGuessROMGame.fixed_hit]
  exact fixed_hop P w decode left T pk sk _ fb _ _ _ [] (by simp [Aligned])

end
end Frodo.Security.Figure5SimDec

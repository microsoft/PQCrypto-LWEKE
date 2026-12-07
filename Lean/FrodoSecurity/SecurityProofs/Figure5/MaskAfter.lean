import SecurityProofs.Figure5.MaskLaw
import SecurityProofs.Figure5.MaskExposure

/-! With arbitrary public G₂ queries after a one-user challenge, separate
the hidden-address guesses made before the challenge from genuine later
public reveals. All prechallenge decapsulations are performed with the
actual secret and fallback. -/
namespace Frodo.Security.Figure5Mask
open Games OracleComp OracleSpec Figure5Game Figure5DecapGuess Figure5DecapGuessROMGame Figure5DecapGuessCCA
open Figure5Public (addr)
open Figure5DecapPatch USimulation DeferredSampling
open scoped Classical ENNReal
noncomputable section
set_option maxHeartbeats 1200000
set_option linter.unusedSectionVars false
variable {PK SK C M S D R K Z SS X Y : Type}

open private Figure5DecapGuess.mono_add from SecurityProofs.Figure5.DecapGuessCore in
private theorem cut {I : Type} {O : OracleSpec I} (ref : Answer O) (mark : Mark O)
    (a : OracleComp O X) (f : X → OracleComp O Bool) :
    probOutput (hits ref mark (a >>= f)) true ≤
      probOutput (hits ref mark a) true + probOutput (simulateQ ref a >>= fun x => hits ref mark (f x)) true := by
  induction a using OracleComp.inductionOn with
  | pure => simp [hits,OracleComp.construct',probOutput_pure]
  | failure => simp [hits,OracleComp.construct',probOutput_pure]
  | query_bind i x k ih =>
    rw [bind_assoc,simulateQ_query_bind,bind_assoc]
    change probOutput (if mark i x then pure true else ref.impl (query i x) >>= _) true ≤
      probOutput (if mark i x then pure true else ref.impl (query i x) >>= _) true + _
    split
    · exact le_self_add
    · exact Figure5DecapGuess.mono_add _ _ _ _ ih

private theorem rom_le [Fintype D] [Nonempty D] [Fintype R] [Nonempty R] [Fintype K] [Nonempty K]
    [Fintype SS] [Nonempty SS] [SelectableType D] [SelectableType (R×K)] [SelectableType SS]
    (a b c : PublicComp (Oracles D R K SS) Bool)
    (law : ∀ T, Pr (fixedTable T a) ≤ Pr (fixedTable T b) + Pr (fixedTable T c)) :
    Pr (runROM a) ≤ Pr (runROM b) + Pr (runROM c) := by
  let cov := Figure5DecapGuessROM.support a ∪ Figure5DecapGuessROM.support b ∪ Figure5DecapGuessROM.support c
  have aa : Figure5DecapGuessROM.support a ⊆ cov := by intro x h; simp [cov,h]
  have bb : Figure5DecapGuessROM.support b ⊆ cov := by intro x h; simp [cov,h]
  have cc : Figure5DecapGuessROM.support c ⊆ cov := by intro x h; simp [cov,h]
  rw [show Pr (runROM a) = _ from Figure5DecapGuessROM.average a cov aa true,
    show Pr (runROM b) = _ from Figure5DecapGuessROM.average b cov bb true,
    show Pr (runROM c) = _ from Figure5DecapGuessROM.average c cov cc true]
  repeat' (rw [← UCCAAverage.mean_add]; apply mean_le; intro t)
  apply law

variable [DecidableEq C] [DecidableEq S] [Fintype M] [Nonempty M] [Fintype S] [Nonempty S]
  [Fintype Z] [Nonempty Z] [Fintype SS] [Nonempty SS]
  [Fintype D] [Nonempty D] [Fintype R] [Nonempty R] [Fintype K] [Nonempty K]
  [SelectableType D] [SelectableType (R×K)] [SelectableType SS]

private def silent : Post PK D R K SS C S X := fun _ _ _ _ => pure false

/-- Return true only on an explicit raw G₂ read by the postchallenge
attacker. Both phases use the same tables, including those accessed by
prechallenge decapsulation. -/
def afterEvent (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (pk : PK) (sk : SK) (fb : Z) (m : M) (s : S)
    (pre : Pre PK D R K SS C S X) (post : Post PK D R K SS C S X) :
    PublicComp (Oracles D R K SS) Bool := do
  let x ← expand P w pk sk fb (pre pk)
  exposed P w pk sk fb m s (post x pk)

open private eval_forward from SecurityProofs.Figure5.MaskLaw
open private fixed_hit from SecurityProofs.Figure5.DecapGuessROMGame

private theorem exposed_split (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (pk : PK) (sk : SK) (fb : Z) (m : M) (s : S)
    (pre : Pre PK D R K SS C S X) (post : Post PK D R K SS C S X) :
    Pr (runROM (exposed P w pk sk fb m s (delayed P w pk sk fb pre post))) ≤
      Pr (runROM (exposed P w pk sk fb m s (delayed P w pk sk fb pre silent))) +
      Pr (runROM (afterEvent P w pk sk fb m s pre post)) := by
  apply rom_le; intro T
  let d := T.G₁ (w.pk pk)
  let ct := challengeCT P w T pk d m s
  let a := addr w m s d
  let pref := expand P w pk sk fb (pre pk)
  let full := Figure5Public.forward (ccaSpec 1 (C×S) SS) pref
  let ref := reply P w T pk sk d fb (logged ct)
  let extra := fun (x : X) (z : SS) => reveal P w T pk sk d fb (logged ct) a (post x pk ct z)
  have swap := STChance.output_comm (fixedTable T pref) (uniform SS) extra true
  have ptrue : Pr (fixedTable T (afterEvent P w pk sk fb m s pre post)) =
      mean (fun z : SS => Pr (fixedTable T pref >>= fun x => extra x z)) := by
    simp only [afterEvent,exposed,fixed_bind,fixed_g1,fixed_g2,pure_bind,Figure5DecapGuessROMGame.fixed_draw,fixed_hit,Pr,← UCCAAverage.uniform_mass]
    exact congrArg ENNReal.toReal swap
  rw [ptrue]
  simp only [exposed,fixed_bind,fixed_hit,Pr]
  repeat' first | rw [fixed_g1] | rw [fixed_g2] | rw [pure_bind]
  simp only [Figure5DecapGuessROMGame.fixed_draw, UCCAAverage.uniform_mass]
  rw [← UCCAAverage.mean_add]
  apply mean_le; intro z
  have eq : simulateQ ref full = fixedTable T pref := eval_forward P w T pk sk d fb (logged ct) pref
  have bound := cut ref (gmark a) full (fun x => post x pk ct z)
  rw [eq] at bound
  have erase : hits ref (gmark a) (full >>= fun _ => (pure false : OracleComp (Full D R K SS C S) _)) =
      hits ref (gmark a) full := by
    generalize full = f
    induction f using OracleComp.inductionOn with
    | pure | failure => rfl
    | query_bind i p k ih =>
      simp only [bind_assoc]
      change (if gmark a i p then pure true else ref.impl (query i p) >>= _) = (if gmark a i p then pure true else ref.impl (query i p) >>= _)
      split
      · rfl
      · exact congrArg _ (funext ih)
  have real := ENNReal.toReal_mono (ENNReal.add_ne_top.mpr ⟨probOutput_ne_top,probOutput_ne_top⟩) bound
  rw [ENNReal.toReal_add probOutput_ne_top probOutput_ne_top] at real
  change Pr (hits ref (gmark a) (full >>= fun x => post x pk ct z)) ≤
    Pr (hits ref (gmark a) (full >>= fun _ => pure false)) + Pr (fixedTable T pref >>= fun x => extra x z)
  rw [erase]; exact real

end
end Frodo.Security.Figure5Mask

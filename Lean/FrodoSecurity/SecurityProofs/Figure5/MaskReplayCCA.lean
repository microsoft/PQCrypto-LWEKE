import SecurityProofs.Figure5.MaskReplayLaw
import SecurityProofs.Figure5.MaskBound

/-! Lift the stopped-prefix comparison through the actual three-table ROM
and both Figure 4 challenge-bit experiments. -/
namespace Frodo.Security.Figure5MaskReplay
open Games OracleComp OracleSpec Figure5Game Figure5DecapGuess Figure5DecapGuessROMGame Figure5DecapGuessCCA USimulation
open Figure5Mask (Oracles Pre Post Q delayed participant)
open Figure5Public (addr closed_coin)
open Figure5DecapPatch
open scoped Classical ENNReal
noncomputable section
set_option maxHeartbeats 1100000
set_option linter.unusedSectionVars false
variable {PK SK C M S D R K Z SS X : Type}
variable [DecidableEq C] [DecidableEq S] [Fintype M] [Nonempty M] [Fintype S] [Nonempty S]
    [Fintype Z] [Nonempty Z] [Fintype SS] [Nonempty SS]
open private Figure5MaskReplay.point Figure5MaskReplay.score from SecurityProofs.Figure5.MaskReplayLaw
open private Figure5Mask.eval_forward from SecurityProofs.Figure5.MaskLaw

private def eventAt (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (pk : PK) (sk : SK) (fb : Z)
    (m : M) (s : S) (pre : Pre PK D R K SS C S X) : PublicComp (Oracles D R K SS) Bool := do
  let (_,seen) ← trace P w pk sk fb (pre pk) []
  let d ← hquery .G₁ (w.pk pk)
  let (r,_) ← hquery .G₂ (addr w m s d)
  return decide ((P.encrypt pk m r,s) ∈ seen)

private def band (a b e : ProbComp Bool) := Pr a ≤ Pr b ∧ Pr b ≤ Pr a + Pr e

private theorem atWord (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (T : Tables D R K SS)
    (pk : PK) (sk : SK) (fb : Z) (ct : C×S) (z : SS) (pre : Pre PK D R K SS C S X) (post : Post PK D R K SS C S X) :
    let run := eval P w T pk sk (T.G₁ (w.pk pk)) fb (logged ct) (X:=Bool)
    band (run (delayed P w pk sk fb pre post ct z)) (run (observer pre post pk ct z)) (Figure5MaskReplay.score P w T pk sk fb ct (pre pk) []) := by
  intro run
  have ⟨lo,hi⟩ := Figure5MaskReplay.point P w T pk sk fb ct (fun x => post x pk ct z) (pre pk) []
  have eq : run (delayed P w pk sk fb pre post ct z) =
      (fixedTable T (Figure5Mask.expand P w pk sk fb (pre pk)) >>= fun x => run (post x pk ct z)) := by
    unfold run delayed eval
    rw [simulateQ_bind]
    congr 1
    apply Figure5Mask.eval_forward
  rw [eq]
  have ub := ENNReal.toReal_mono (ENNReal.add_ne_top.mpr ⟨probOutput_ne_top,probOutput_ne_top⟩) hi
  rw [ENNReal.toReal_add probOutput_ne_top probOutput_ne_top] at ub
  exact ⟨ENNReal.toReal_mono probOutput_ne_top lo,ub⟩

open private Figure5Mask.bind_bound from SecurityProofs.Figure5.MaskBound in
private theorem liftBand {Y : Type} (p : ProbComp Y) (a b e : Y → ProbComp Bool) (h : ∀ y, band (a y) (b y) (e y)) :
    band (p >>= a) (p >>= b) (p >>= e) := by
  constructor
  · apply ENNReal.toReal_mono probOutput_ne_top
    simp only [probOutput_bind_eq_tsum]
    apply ENNReal.tsum_le_tsum; intro y
    exact mul_le_mul_left' ((ENNReal.toReal_le_toReal probOutput_ne_top probOutput_ne_top).mp (h y).1) _
  · exact Figure5Mask.bind_bound _ _ _ _ fun y => (h y).2

private theorem fixedBand (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (T : Tables D R K SS)
    (pk : PK) (sk : SK) (fb : Z) (m : M) (s : S) (b : Bool) (pre : Pre PK D R K SS C S X) (post : Post PK D R K SS C S X) :
    band (fixedTable T (Figure5DecapGuessROMGame.round P w pk sk fb m s (delayed P w pk sk fb pre post) b))
      (fixedTable T (Figure5DecapGuessROMGame.round P w pk sk fb m s (observer pre post pk) b)) (fixedTable T (eventAt P w pk sk fb m s pre)) := by
  let ct := challengeCT P w T pk (T.G₁ (w.pk pk)) m s
  let d := T.G₁ (w.pk pk)
  have ev : fixedTable T (eventAt P w pk sk fb m s pre) = Figure5MaskReplay.score P w T pk sk fb ct (pre pk) [] := by
    simp only [Figure5MaskReplay.score,eventAt,fixed_bind,fixed_g1,fixed_g2,fixed_pure,pure_bind]; rfl
  rw [ev]
  cases b
  · simp only [Figure5DecapGuessROMGame.round,Bool.false_eq_true,if_false,fixed_bind,fixed_g1,fixed_g2,fixed_f,pure_bind,fixed_post]
    apply atWord
  · simp only [Figure5DecapGuessROMGame.round,if_true,fixed_bind,fixed_g1,fixed_g2,Figure5DecapGuessROMGame.fixed_draw,pure_bind,fixed_post]
    have h := liftBand (uniform SS) _ _ _ (fun z => atWord P w T pk sk fb ct z pre post)
    have eq : Pr (uniform SS >>= fun _ => Figure5MaskReplay.score P w T pk sk fb ct (pre pk) []) = Pr (Figure5MaskReplay.score P w T pk sk fb ct (pre pk) []) := by
      rw [Pr,probOutput_bind_of_const _ _ _ _ (fun _ => rfl)]; simp [uniform,Pr]
    simpa only [band,eq] using! h

variable [Fintype D] [Nonempty D] [Fintype R] [Nonempty R] [Fintype K] [Nonempty K]
    [SelectableType D] [SelectableType (R×K)] [SelectableType SS]
local instance fin (i : HashIndex) : Fintype ((Oracles D R K SS).range i) := by cases i <;> dsimp [Oracles,hashSpec,OracleSpec.range] <;> infer_instance
local instance ne (i : HashIndex) : Nonempty ((Oracles D R K SS).range i) := by cases i <;> dsimp [Oracles,hashSpec,OracleSpec.range] <;> infer_instance

open private Figure5Mask.rom_le from SecurityProofs.Figure5.MaskAfter in
private theorem romBand (a b e : PublicComp (Oracles D R K SS) Bool) (h : ∀ T, band (fixedTable T a) (fixedTable T b) (fixedTable T e)) :
    band (runROM a) (runROM b) (runROM e) := by
  constructor
  · have lo := Figure5Mask.rom_le a b (pure false) (fun T => by simpa [Pr,fixed_pure] using (h T).1)
    simpa [Pr,runROM,StateT.run'_eq] using lo
  · exact Figure5Mask.rom_le b a e (fun T => (h T).2)

open private Figure5DecapGuessROM.atTable Figure5DecapGuessROM.asTables from SecurityProofs.Figure5.DecapGuessROM in
private theorem replay_setup (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (pre : Pre PK D R K SS C S X) :
    Pr (replayGame P w pre) = Pr (setup P S Z >>= fun v => runROM (eventAt P w v.1.1 v.1.2 v.2.1 v.2.2.1 v.2.2.2 pre)) := by
  simp only [replayGame,setup,bind_assoc,pure_bind]
  apply congrArg ENNReal.toReal
  simp only [probOutput_bind_eq_tsum]
  apply tsum_congr; rintro ⟨pk,sk⟩
  apply congrArg _; apply tsum_congr; intro fb
  apply congrArg _
  let samples := (do let m ← uniform M; let s ← uniform S; return (m,s) : ProbComp (M×S))
  have eq := closed_coin samples (fun t => eventAt P w pk sk fb t.1 t.2 pre)
  have same : probOutput (runROM (do let (_,seen) ← trace P w pk sk fb (pre pk) []; let (ct,_) ← (saltedFO (SS:=SS) P w).encaps pk; return decide (ct ∈ seen))) true =
      probOutput (runROM ((liftM samples : PublicComp (Oracles D R K SS) _) >>= fun t => eventAt P w pk sk fb t.1 t.2 pre)) true := by
    apply ROMExt.probOutput_congr; intro T
    rw [Figure5DecapGuessROM.atTable,Figure5DecapGuessROM.atTable]
    simp only [eventAt,saltedFO,sfoEncAt,fixed_bind,Figure5DecapGuessROMGame.fixed_draw,fixed_g1,fixed_g2,fixed_f,fixed_pure,pure_bind,bind_assoc]
    have swap := STChance.output_comm (fixedTable (Figure5DecapGuessROM.asTables T) (trace P w pk sk fb (pre pk) [])) samples
      (fun t e => (pure (decide ((P.encrypt pk e.1 ((Figure5DecapGuessROM.asTables T).G₂ (addr w e.1 e.2 ((Figure5DecapGuessROM.asTables T).G₁ (w.pk pk)))).1,e.2) ∈ t.2)) : ProbComp Bool)) true
    simpa only [samples,bind_assoc,pure_bind] using! swap
  rw [eq] at same
  simpa only [samples,bind_assoc,pure_bind,probOutput_bind_eq_tsum] using same

open private Figure5Mask.game_law from SecurityProofs.Figure5.MaskCCA
open private Figure5DecapGuessCCA.restored from SecurityProofs.Figure5.DecapGuessCCA

/-- Returning a fixed guess at the first earlier replay gives a one-sided
increase in both raw accept probabilities, hence a single replay charge. -/
theorem transfer_gap (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (pre : Pre PK D R K SS C S X) (post : Post PK D R K SS C S X)
    : |Pr (runROM (restore false (marked P w 1 1 (participant pre post)))) -
        Pr (runROM (restore true (marked P w 1 1 (participant pre post))))| ≤
      |Pr (runROM (restore false (marked P w 1 1 (Figure5DecapOnly.first (observer pre post))))) -
        Pr (runROM (restore true (marked P w 1 1 (Figure5DecapOnly.first (observer pre post)))))| + Pr (replayGame P w pre) := by
  rw [Figure5Mask.game_law,Figure5Mask.game_law,Figure5DecapGuessCCA.restored,Figure5DecapGuessCCA.restored,replay_setup]
  have two (b : Bool) := liftBand (setup P S Z) _ _ _ (fun v =>
    romBand _ _ _ (fun T => fixedBand P w T v.1.1 v.1.2 v.2.1 v.2.2.1 v.2.2.2 b pre post))
  obtain ⟨lo,hi⟩ := two false
  obtain ⟨lo',hi'⟩ := two true
  have numeric (x y a b e : ℝ) (h₁ : x ≤ a) (h₂ : a ≤ x+e) (h₃ : y ≤ b) (h₄ : b ≤ y+e) :
      |x-y| ≤ |a-b|+e := by
    have hp := le_abs_self (a-b)
    have hn := neg_le_abs (a-b)
    exact abs_le.mpr ⟨by linarith,by linarith⟩
  exact numeric _ _ _ _ _ lo hi lo' hi'

end
end Frodo.Security.Figure5MaskReplay

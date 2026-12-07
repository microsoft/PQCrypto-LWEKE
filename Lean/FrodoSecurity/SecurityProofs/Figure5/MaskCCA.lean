import SecurityProofs.Figure5.MaskLaw
import SecurityProofs.Figure5.MaskExposure

/-! A Figure 4 adversary has a private, adaptive prefix with real
decapsulation, issues one challenge, then resumes with its saved state. -/
namespace Frodo.Security.Figure5Mask
open Games OracleComp OracleSpec Figure5Game Figure5DecapGuess Figure5DecapGuessROMGame Figure5DecapGuessCCA
open Figure5Public (closed_coin)
open Figure5DecapPatch USimulation
open scoped Classical ENNReal
noncomputable section
set_option maxHeartbeats 1400000
set_option linter.unusedSectionVars false
variable {PK SK C M S D R K Z SS X : Type}
variable [DecidableEq C] [DecidableEq S] [Fintype M] [Nonempty M] [Fintype S] [Nonempty S]
  [Fintype Z] [Nonempty Z] [Fintype SS] [Nonempty SS]

open private fix_prefix collect suffix from SecurityProofs.Figure5.MaskLaw
open private bind_output from SecurityProofs.Figure5.DecapGuessCCA

private theorem open_game (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (b : Bool)
    (A : Attack 1 PK D R K SS C S) :
    restore b (marked P w 1 1 A) = ((saltedFO (SS:=SS) P w).keygen >>= fun key =>
      Games.play (ccaHandler (saltedFO P w) (fun _ : Fin 1 => key) b) (A fun _ => key.1)
        (Hist.empty : Hist 1 1 (C×S)) >>= fun z => pure z.1) := by
  simp only [marked,markedWith,restore_bind,restore_lift,restore_pure,recover_playWith,drawKeys,bind_assoc,pure_bind]
  apply congrArg (fun f => (saltedFO (SS:=SS) P w).keygen >>= f)
  funext key
  have single : Fin.cases key Fin.elim0 = (fun _ : Fin 1 => key) := by
    funext i
    have eq : i = 0 := Fin.ext (by omega)
    subst i; rfl
  rw [single]
  have pub : (fun i : Fin 1 => ((Fin.cases key Fin.elim0 : Fin 1 → PK × SK × PK × Z × D) i).1) = (fun _ : Fin 1 => key.1) := by
    funext i
    have eq : i = 0 := Fin.ext (by omega)
    subst i; rfl
  rw [pub]; rfl

private theorem fixed_game (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (b : Bool)
    (pre : Pre PK D R K SS C S X) (post : Post PK D R K SS C S X) (T : Tables D R K SS) :
    probOutput (fixedTable T (restore b (marked P w 1 1 (participant pre post)))) true =
      probOutput (setup P S Z >>= fun v => fixedTable T (Figure5DecapGuessROMGame.round P w
        v.1.1 v.1.2 v.2.1 v.2.2.1 v.2.2.2 (delayed P w v.1.1 v.1.2 v.2.1 pre post) b)) true := by
  rw [open_game]
  simp only [setup,saltedFO,sfoKeyAt,fixed_bind,Figure5DecapGuessROMGame.fixed_draw,fixed_g1,fixed_pure,pure_bind,bind_assoc]
  apply bind_output; rintro ⟨pk,sk⟩
  apply bind_output; intro fb
  let d := T.G₁ (w.pk pk)
  let key := (pk,sk,pk,fb,d)
  let ks := fun _ : Fin 1 => key
  change probOutput (fixedTable T (Games.play (ccaHandler (saltedFO P w) ks b)
    (participant pre post (fun _ => pk)) (Hist.empty : Hist 1 1 (C×S))) >>= fun v => pure v.1) true = _
  unfold participant Games.play
  rw [simulateQ_bind,StateT.run_bind,fixed_bind]
  change probOutput ((fixedTable T (Games.play (ccaHandler (saltedFO P w) ks b) (send (pre pk))
    (Hist.empty : Hist 1 1 (C×S))) >>= _) >>= _) true = _
  rw [fix_prefix P w T pk sk fb b (pre pk)]
  simp only [bind_assoc,pure_bind,Function.comp_def]
  apply Eq.trans _ (collect P w T pk sk fb b pre post)
  apply bind_output; intro x
  have eq := suffix P w T pk sk fb b (post x)
  simpa only [fixed_bind,fixed_pure] using! eq

variable [Fintype D] [Nonempty D] [Fintype R] [Nonempty R] [Fintype K] [Nonempty K]
  [SelectableType D] [SelectableType (R×K)] [SelectableType SS]
local instance fin (i : HashIndex) : Fintype ((Oracles D R K SS).range i) := by cases i <;> dsimp [Oracles,hashSpec,OracleSpec.range] <;> infer_instance
local instance ne (i : HashIndex) : Nonempty ((Oracles D R K SS).range i) := by cases i <;> dsimp [Oracles,hashSpec,OracleSpec.range] <;> infer_instance

open private Figure5DecapGuessROM.atTable from SecurityProofs.Figure5.DecapGuessROM in
private theorem game_law (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (b : Bool)
    (pre : Pre PK D R K SS C S X) (post : Post PK D R K SS C S X) :
    Pr (runROM (restore b (marked P w 1 1 (participant pre post)))) =
      Pr (setup P S Z >>= fun v => runROM (Figure5DecapGuessROMGame.round P w
        v.1.1 v.1.2 v.2.1 v.2.2.1 v.2.2.2 (delayed P w v.1.1 v.1.2 v.2.1 pre post) b)) := by
  rw [← closed_coin]
  apply congrArg ENNReal.toReal
  apply ROMExt.probOutput_congr; intro T
  rw [Figure5DecapGuessROM.atTable,Figure5DecapGuessROM.atTable,fixed_bind,Figure5DecapGuessROMGame.fixed_draw]
  exact fixed_game P w b pre post _

/-- No public G₂ bound is needed after the challenge in this intermediate
result. The exposed computation monitors public queries in the suffix and
each raw derivation request of the inlined prefix. -/
theorem indCCA_exposed (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (bd : bindsDerivation w) (bf : Figure5DecapExclusion.bindsCiphertext w) (inj : Function.Injective w.key)
    (pre : Pre PK D R K SS C S X) (post : Post PK D R K SS C S X) (qPre qPost : ℕ)
    (prefixBudget : ∀ pk, Within fPre (pre pk) qPre)
    (suffixBudget : ∀ x pk ct z, Within fCost (post x pk ct z) qPost)
    (ok : probFailure (runROM (indCCA (saltedFO P w) 1 1 (participant pre post))) = 0) :
    indAdvantage (runROM (indCCA (saltedFO P w) 1 1 (participant pre post))) ok ≤
      Pr (setup P S Z >>= fun v => runROM (exposed P w v.1.1 v.1.2 v.2.1 v.2.2.1 v.2.2.2
        (delayed P w v.1.1 v.1.2 v.2.1 pre post))) + ((qPre+qPost:ℕ):ℝ)/Fintype.card K := by
  rw [Figure5Game.normalized]
  change |Pr _ - Pr _| ≤ _
  rw [game_law,game_law]
  apply Figure5Split.mixture_gap _ _ _ _ _ (by positivity)
  intro v
  apply round_gap P w bd bf inj
  intro ct z
  exact Within.bind (expanded_budget P w v.1.1 v.1.2 v.2.1 _ true qPre (prefixBudget _))
    (fun x => suffixBudget x _ ct z)

/-- The prefix may make arbitrary adaptive G₂ queries. Only the suffix
must avoid explicit G₂ reads for the quantitative result. -/
theorem indCCA_no_later_g2 (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (bd : bindsDerivation w) (bf : Figure5DecapExclusion.bindsCiphertext w) (inj : Function.Injective w.key)
    (pre : Pre PK D R K SS C S X) (post : Post PK D R K SS C S X) (qG qPre qPost : ℕ)
    (deriv : ∀ pk, Within gPre (pre pk) qG) (prefixBudget : ∀ pk, Within fPre (pre pk) qPre)
    (suffixBudget : ∀ x pk ct z, Within fCost (post x pk ct z) qPost)
    (quiet : ∀ x pk ct z, Within gCost (post x pk ct z) 0)
    (ok : probFailure (runROM (indCCA (saltedFO P w) 1 1 (participant pre post))) = 0) :
    indAdvantage (runROM (indCCA (saltedFO P w) 1 1 (participant pre post))) ok ≤
      (qG:ℝ)/((Fintype.card M:ℝ)*Fintype.card S) + ((qPre+qPost:ℕ):ℝ)/Fintype.card K := by
  apply (indCCA_exposed P w bd bf inj pre post qPre qPost prefixBudget suffixBudget ok).trans
  apply add_le_add_left
  unfold setup
  simp only [bind_assoc,pure_bind]
  apply STChance.bounded_continuation _ _ _ (by positivity); rintro ⟨pk,sk⟩
  apply STChance.bounded_continuation _ _ _ (by positivity); intro fb
  exact exposed_prefix_bound P w bd pk sk fb pre post qG (deriv pk) (fun x ct z => quiet x pk ct z)

end
end Frodo.Security.Figure5Mask

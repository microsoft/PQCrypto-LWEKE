import SecurityProofs.Shared.ProbCompLaws
import SecurityProofs.Figure5.OneChallengeForm
import SecurityProofs.Figure5.MaskCCA

/-! The arbitrary single-user cap-one Figure 4 game and its two-phase form
have the same complete scored distribution. Even before the challenge the
attacker can issue decapsulations; both sides forward them to the actual
empty history. -/
namespace Frodo.Security.Figure5OneChallengeForm
open Games OracleComp OracleSpec Figure5Game Figure5DecapGuess
open scoped Classical ENNReal
noncomputable section
set_option maxHeartbeats 1600000
set_option linter.unusedSectionVars false
variable {PK SK C M S D R K Z SS X Y : Type}
  [DecidableEq C] [DecidableEq S] [Fintype M] [Nonempty M] [Fintype S] [Nonempty S]
  [Fintype Z] [Nonempty Z] [Fintype SS] [Nonempty SS]

private def obs (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (T : Tables D R K SS)
    (ks : Keys 1 PK SK Z D) (b : Bool) (p : Src D R K SS C S Bool) (out : Bool → Bool) (y : Bool) :=
  probOutput (fixedTable T (Games.play (ccaHandler (saltedFO P w) ks b) p (Hist.empty : Hist 1 1 (C×S)) >>=
    fun z => pure (out z.1))) y

private theorem obs_public (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (T : Tables D R K SS)
    (ks : Keys 1 PK SK Z D) (b : Bool) (i : ℕ ⊕ HashIndex) (x : (PublicOracles (hashSpec D R K SS)).domain i)
    (k l : (PublicOracles (hashSpec D R K SS)).range i → Src D R K SS C S Bool) (out : Bool → Bool) (y : Bool)
    (eq : ∀ t, obs P w T ks b (k t) out y = obs P w T ks b (l t) out y) :
    obs P w T ks b (OracleComp.lift (query (spec:=Full D R K SS C S) (.inl i) x) >>= k) out y =
    obs P w T ks b (OracleComp.lift (query (spec:=Full D R K SS C S) (.inl i) x) >>= l) out y := by
  let h := (Hist.empty : Hist 1 1 (C×S))
  let adv := ccaHandler (limit:=1) (saltedFO (SS:=SS) P w) ks b
  let ask := OracleComp.lift (query (spec:=PublicOracles (hashSpec D R K SS)) i x)
  have step (f : (PublicOracles (hashSpec D R K SS)).range i → Src D R K SS C S Bool) :
      Games.play adv (OracleComp.lift (query (spec:=Full D R K SS C S) (.inl i) x) >>= f) h =
        (ask >>= fun v => Games.play adv (f v) h) := by
    unfold Games.play
    erw [simulateQ_query_bind,StateT.run_bind]
    change ((ask >>= fun v => pure (v,h)) >>= _) = _
    simp only [bind_assoc,pure_bind]; rfl
  have law (f : (PublicOracles (hashSpec D R K SS)).range i → Src D R K SS C S Bool) :
      obs P w T ks b (OracleComp.lift (query (spec:=Full D R K SS C S) (.inl i) x) >>= f) out y =
        probOutput (fixedTable T ask >>= fun v => fixedTable T
          (Games.play adv (f v) h >>= fun z => pure (out z.1))) y := by
    unfold obs
    change probOutput (fixedTable T (Games.play adv _ h >>= _)) y = _
    rw [step,bind_assoc,fixed_bind]
  rw [law k,law l]
  exact ProbCompLaws.output_bind_congr _ y eq

private theorem obs_decap (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (T : Tables D R K SS)
    (ks : Keys 1 PK SK Z D) (b : Bool) (ct : C×S) (k l : Option SS → Src D R K SS C S Bool) (out : Bool → Bool) (y : Bool)
    (eq : ∀ t, obs P w T ks b (k t) out y = obs P w T ks b (l t) out y) :
    obs P w T ks b (OracleComp.lift (query (spec:=Full D R K SS C S) (.inr (.inr ())) (0,ct)) >>= k) out y =
    obs P w T ks b (OracleComp.lift (query (spec:=Full D R K SS C S) (.inr (.inr ())) (0,ct)) >>= l) out y := by
  let h := (Hist.empty : Hist 1 1 (C×S))
  let adv := ccaHandler (limit:=1) (saltedFO (SS:=SS) P w) ks b
  let ask := allowedDecaps (saltedFO (SS:=SS) P w) (fun j => (ks j).2) h 0 ct
  have step (f : Option SS → Src D R K SS C S Bool) :
      Games.play adv (OracleComp.lift (query (spec:=Full D R K SS C S) (.inr (.inr ())) (0,ct)) >>= f) h =
        (ask >>= fun v => Games.play adv (f v) h) := by
    unfold Games.play
    erw [simulateQ_query_bind,StateT.run_bind]
    change ((ask >>= fun v => pure (v,h)) >>= _) = _
    simp only [bind_assoc,pure_bind]; rfl
  have law (f : Option SS → Src D R K SS C S Bool) :
      obs P w T ks b (OracleComp.lift (query (spec:=Full D R K SS C S) (.inr (.inr ())) (0,ct)) >>= f) out y =
        probOutput (fixedTable T ask >>= fun v => fixedTable T
          (Games.play adv (f v) h >>= fun z => pure (out z.1))) y := by
    unfold obs
    change probOutput (fixedTable T (Games.play adv _ h >>= _)) y = _
    rw [step,bind_assoc,fixed_bind]
  rw [law k,law l]
  exact ProbCompLaws.output_bind_congr _ y eq

open private Figure5DecapGuessCCA.first_play from SecurityProofs.Figure5.DecapGuessCCA in
private theorem skip (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (T : Tables D R K SS)
    (ks : Keys 1 PK SK Z D) (b v : Bool) (out : Bool → Bool) (y : Bool) :
    obs P w T ks b (rebuild (pure v)) out y = obs P w T ks b (pure v) out y := by
  let a : Figure5DecapGuessCCA.Observer PK D R K SS C S := fun _ _ _ => pure v
  let adv := ccaHandler (limit:=1) (saltedFO (SS:=SS) P w) ks b
  let h := (Hist.empty : Hist 1 1 (C×S))
  let pub := fun i => (ks i).1
  have e := Figure5DecapGuessCCA.first_play b P w ks a
  have fix_draw {X : Type} (c : ProbComp X) : fixedTable T (liftM c) = c := UChallengeGame.unif_forward _ _
  have liftScore (p : Src D R K SS C S Bool) : obs P w T ks b p out y =
      probOutput (fixedTable T ((Games.play adv p h >>= fun z => pure z.1) >>= fun z => pure (out z))) y := by
    simp only [obs,bind_assoc,pure_bind]; rfl
  rw [liftScore, liftScore]
  change probOutput (fixedTable T ((Games.play adv (Figure5DecapOnly.first a pub) h >>= fun z => pure z.1) >>= fun z => pure (out z))) y = _
  rw [e]
  simp only [a,Games.play,simulateQ_pure,StateT.run_pure,saltedFO,sfoEncAt,bind_assoc,pure_bind,fixed_bind,fixed_pure,fix_draw,fixed_g1,fixed_g2,fixed_f]
  have draw_const {α : Type} [Fintype α] [Nonempty α] (k : ProbComp Bool) :
      probOutput (uniform α >>= fun _ => k) y = probOutput k y := by
    rw [probOutput_bind_of_const _ _ _ _ (fun _ => rfl)]; simp [uniform]
  repeat' first | rw [fixed_g1] | rw [fixed_g2] | rw [fixed_f] | rw [pure_bind]
  rw [probOutput_bind_of_const (uniform M) _ y (probOutput (pure (out v) : ProbComp Bool) y) ?_]
  · simp [uniform]
  intro m
  rw [probOutput_bind_of_const (uniform S) _ y (probOutput (pure (out v) : ProbComp Bool) y) ?_]
  · simp [uniform]
  intro s
  rw [pure_bind, fixed_g2, pure_bind, fixed_f, pure_bind]
  exact draw_const _

private theorem obs_eq (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (T : Tables D R K SS)
    (ks : Keys 1 PK SK Z D) (b : Bool) (p : Src D R K SS C S Bool) (out : Bool → Bool) (y : Bool) :
    obs P w T ks b (rebuild p) out y = obs P w T ks b p out y := by
  induction p using OracleComp.inductionOn with
  | pure v => exact skip P w T ks b v out y
  | failure => rfl
  | query_bind i x k ih =>
    rcases i with i | (j | j)
    · erw [rebuild_public i x k]; exact obs_public P w T ks b i x _ _ out y ih
    · cases j
      change Fin 1 at x
      have z : x = (0 : Fin 1) := Subsingleton.elim _ _; subst x; exact congrArg (fun t => obs P w T ks b t out y) (rebuild_challenge k)
    · cases j
      obtain ⟨j,ct⟩ := x
      have z : j = 0 := Subsingleton.elim _ _; subst j
      erw [rebuild_decap ct k]; exact obs_decap P w T ks b ct _ _ out y ih

variable [Fintype D] [Nonempty D] [Fintype R] [Nonempty R] [Fintype K] [Nonempty K]
  [SelectableType D] [SelectableType (R×K)] [SelectableType SS]

local instance fin (i : HashIndex) : Fintype ((hashSpec D R K SS).range i) := by
  cases i <;> dsimp [hashSpec,OracleSpec.range] <;> infer_instance
local instance ne (i : HashIndex) : Nonempty ((hashSpec D R K SS).range i) := by
  cases i <;> dsimp [hashSpec,OracleSpec.range] <;> infer_instance


open private Figure5DecapGuessROM.atTable from SecurityProofs.Figure5.DecapGuessROM

/-- The entire scored Figure 4 distribution, including possible abort. -/
theorem game_law (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (A : Attack 1 PK D R K SS C S) :
    (evalDist (runROM (indCCA (saltedFO (SS:=SS) P w) 1 1 (normalized A)))).run =
      (evalDist (runROM (indCCA (saltedFO P w) 1 1 A))).run := by
  apply evalDist_ext_probEvent; intro y
  apply ROMExt.probOutput_congr; intro T
  rw [Figure5DecapGuessROM.atTable,Figure5DecapGuessROM.atTable]
  unfold indCCA
  rw [fixed_bind,fixed_bind]
  apply ProbCompLaws.output_bind_congr; intro b
  unfold indCCAFixed
  rw [fixed_bind,fixed_bind]
  apply ProbCompLaws.output_bind_congr; intro ks
  change obs P w _ ks b (normalized A _) (fun v => v == b) y = obs P w _ ks b (A _) (fun v => v == b) y
  rw [normal_eq]
  exact obs_eq P w _ ks b _ (fun v => v == b) y

/-- Equality before Figure 4 scoring and for each value of its bit. -/
theorem raw_law (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (A : Attack 1 PK D R K SS C S) (b : Bool) :
    (evalDist (runROM (restore b (marked P w 1 1 (normalized A))))).run =
      (evalDist (runROM (restore b (marked P w 1 1 A)))).run := by
  apply evalDist_ext_probEvent; intro y
  apply ROMExt.probOutput_congr; intro T
  rw [Figure5DecapGuessROM.atTable,Figure5DecapGuessROM.atTable]
  simp only [marked,markedWith,restore_bind,restore_lift,restore_pure,recover_playWith]
  rw [fixed_bind,fixed_bind]
  apply ProbCompLaws.output_bind_congr; intro ks
  change obs P w _ ks b (normalized A _) id y = obs P w _ ks b (A _) id y
  rw [normal_eq]
  exact obs_eq P w _ ks b _ id y

end
end Frodo.Security.Figure5OneChallengeForm

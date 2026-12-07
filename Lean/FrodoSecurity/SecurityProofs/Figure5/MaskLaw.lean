import SecurityProofs.Figure5.Mask

/-! At fixed tables the expanded prefix has the original empty-blacklist
semantics and commutes with the independent challenge draws. -/
namespace Frodo.Security.Figure5Mask
open Games OracleComp OracleSpec SimOracle Figure5Game Figure5DecapGuess Figure5DecapGuessROMGame
open Figure5DecapGuessCCA
open Figure5Public (addr closed_coin)
open Figure5DecapPatch USimulation
open scoped Classical ENNReal
noncomputable section
set_option maxHeartbeats 1400000
set_option linter.unusedSectionVars false
variable {PK SK C M S D R K Z SS X : Type}
variable [DecidableEq C] [DecidableEq S] [Fintype M] [Nonempty M] [Fintype S] [Nonempty S]
  [Fintype Z] [Nonempty Z] [Fintype SS] [Nonempty SS]

open private bind_output first_play from SecurityProofs.Figure5.DecapGuessCCA

private theorem fix_prefix (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (T : Tables D R K SS) (pk : PK) (sk : SK) (fb : Z) (b : Bool) (a : OracleComp (Q D R K SS C S) X) :
    let d := T.G₁ (w.pk pk)
    let h := (Hist.empty : Hist 1 1 (C×S))
    let ks := fun _ : Fin 1 => (pk,sk,pk,fb,d)
    fixedTable T (Games.play (ccaHandler (saltedFO P w) ks b) (send a) h) =
      (fixedTable T (expand P w pk sk fb a) >>= fun v => pure (v,h)) := by
  intro d h ks
  induction a using OracleComp.inductionOn with
  | pure => simp [Games.play,send,expand]
  | failure => simp [Games.play,send,expand,fixedTable,StateT.run_failure']
  | query_bind i x k ih =>
    rcases i with i|j
    · change fixedTable T ((simulateQ (idOracle ++ₛₒ ccaHandler (saltedFO P w) ks b : QueryImpl _ (Handler (Oracles D R K SS) (Hist 1 1 (C×S)))) (OracleComp.lift (query (spec:=Full D R K SS C S) (.inl i) x) >>= fun v => send (k v))).run h) = _
      erw [simulateQ_query_bind,StateT.run_bind]
      change fixedTable T (((OracleComp.lift (query (spec:=PublicOracles (Oracles D R K SS)) i x)) >>= fun y => pure (y,h)) >>= _) = _
      simp only [expand,simulateQ_query_bind,fixed_bind,fixed_pure,bind_assoc,pure_bind,Function.comp_def]
      exact congrArg _ (funext ih)
    · cases j
      obtain ⟨c,s⟩ := x
      change fixedTable T ((simulateQ (idOracle ++ₛₒ ccaHandler (saltedFO P w) ks b : QueryImpl _ (Handler (Oracles D R K SS) (Hist 1 1 (C×S)))) (OracleComp.lift (query (spec:=Full D R K SS C S) (.inr (.inr ())) (0,(c,s))) >>= fun v => send (k v))).run h) = _
      erw [simulateQ_query_bind,StateT.run_bind]
      change fixedTable T ((allowedDecaps (saltedFO P w) (fun i => (ks i).2) h 0 (c,s) >>= fun y => pure (y,h)) >>= _) = _
      have eq : fixedTable T (allowedDecaps (saltedFO P w) (fun i => (ks i).2) h 0 (c,s)) =
          fixedTable T ((expandQuery P w pk sk fb).impl (query (spec:=Q D R K SS C S) (.inr ()) (c,s))) := by
        have query_eq : @originalQuery R D K SS = @hquery D R K SS := rfl
        simp only [ks,h,allowedDecaps,Hist.empty,List.not_mem_nil,if_false,saltedFO,sfoDecAt,
          expandQuery,Figure5GameSelected.selectedDec,query_eq,fixed_map,fixed_bind,fixed_g1,fixed_g2,
          fixed_f,pure_bind,fixed_pure,map_pure,d]
        repeat' first | rw [fixed_g1] | rw [fixed_g2] | rw [fixed_f] | rw [pure_bind] | rw [map_pure] | rw [fixed_pure]
        first | rfl | split <;> rfl
      simp only [expand,simulateQ_query_bind,fixed_bind,fixed_pure,bind_assoc,pure_bind,Function.comp_def,eq]
      exact congrArg _ (funext ih)

private theorem suffix (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (T : Tables D R K SS) (pk : PK) (sk : SK) (fb : Z) (b : Bool) (A : Figure5DecapGuessCCA.Observer PK D R K SS C S) :
    let d := T.G₁ (w.pk pk)
    let ks := fun _ : Fin 1 => (pk,sk,pk,fb,d)
    probOutput (fixedTable T (Games.play (ccaHandler (saltedFO P w) ks b)
      (Figure5DecapOnly.first A (fun _ => pk)) (Hist.empty : Hist 1 1 (C×S)) >>= fun z => pure z.1)) true =
    probOutput (uniform M >>= fun m => uniform S >>= fun s => fixedTable T
      (Figure5DecapGuessROMGame.round P w pk sk fb m s (A pk) b)) true := by
  intro d ks
  rw [first_play b P w ks A]
  simp only [saltedFO,sfoEncAt,fixed_bind,Figure5DecapGuessROMGame.fixed_draw,fixed_g1,fixed_g2,fixed_f,fixed_pure,pure_bind,bind_assoc]
  apply bind_output; intro m
  apply bind_output; intro s
  let ct := challengeCT P w T pk d m s
  let a := addr w m s d
  let val := T.F (Figure5DecapExclusion.finish w ct (.inl (T.G₂ a).2))
  have full : ¬ ((logged ct).entries 0).length < 1 := by
    change ¬ 1 < 1
    exact Nat.lt_irrefl 1
  have endgame (z : SS) :
      (fixedTable T (Games.play (ccaHandler (saltedFO P w) ks b) (A pk ct z) (logged ct)) >>= fun v => pure v.1) =
        eval P w T pk sk d fb (logged ct) (A pk ct z) := by
    rw [eval_play P w T pk sk d fb _ b _ full]; simp
  change probOutput (uniform SS >>= fun y => (fixedTable T (Games.play (ccaHandler (saltedFO P w) ks b)
    (A pk ct (if b then y else val)) (logged ct)) >>= fun v => pure v.1)) true = _
  simp only [endgame]
  cases b
  · simp only [Bool.false_eq_true,if_false,Figure5DecapGuessROMGame.round,fixed_bind,fixed_g1,fixed_g2,fixed_f,pure_bind,fixed_post]
    rw [probOutput_bind_of_const _ _ _ _ (fun _ => rfl)]; simp [uniform]; rfl
  · simp only [Figure5DecapGuessROMGame.round,if_true,fixed_bind,fixed_g1,fixed_g2,pure_bind,Figure5DecapGuessROMGame.fixed_draw,fixed_post]; rfl

private theorem eval_forward (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (T : Tables D R K SS)
    (pk : PK) (sk : SK) (d : D) (fb : Z) (h : Hist 1 cap (C×S)) (p : PublicComp (Oracles D R K SS) X) :
    eval P w T pk sk d fb h (Figure5Public.forward (ccaSpec 1 (C×S) SS) p) = fixedTable T p := by
  induction p using OracleComp.inductionOn with
  | pure | failure => rfl
  | query_bind i x k ih =>
    simp only [eval,Figure5Public.forward,simulateQ_query_bind,fixed_bind]
    erw [simulateQ_query_bind]
    rcases i with n|(⟨⟩|⟨⟩|⟨⟩)
    · exact congrArg _ (funext ih)
    · change (pure (T.G₁ x) >>= _) = (pure (T.G₁ x) >>= _)
      exact congrArg _ (funext ih)
    · change (pure (T.G₂ x) >>= _) = (pure (T.G₂ x) >>= _)
      exact congrArg _ (funext ih)
    · change (pure (T.F x) >>= _) = (pure (T.F x) >>= _)
      exact congrArg _ (funext ih)

private theorem collect (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (T : Tables D R K SS) (pk : PK) (sk : SK) (fb : Z) (b : Bool)
    (pre : Pre PK D R K SS C S X) (post : Post PK D R K SS C S X) :
    probOutput (fixedTable T (expand P w pk sk fb (pre pk)) >>= fun x =>
      uniform M >>= fun m => uniform S >>= fun s =>
      fixedTable T (Figure5DecapGuessROMGame.round P w pk sk fb m s (post x pk) b)) true =
    probOutput (uniform M >>= fun m => uniform S >>= fun s => fixedTable T
      (Figure5DecapGuessROMGame.round P w pk sk fb m s (delayed P w pk sk fb pre post) b)) true := by
  let pref := fixedTable T (expand P w pk sk fb (pre pk))
  let d := T.G₁ (w.pk pk)
  let issue := do
    let m ← uniform M
    let s ← uniform S
    let ct := challengeCT P w T pk d m s
    let z ← if b then uniform SS else pure (T.F (Figure5DecapExclusion.finish w ct (.inl (T.G₂ (addr w m s d)).2)))
    return (ct,z)
  let rest := fun (x : X) (e : (C×S)×SS) => eval P w T pk sk d fb (logged e.1) (post x pk e.1 e.2)
  have same (A : After D R K SS C S) : (uniform M >>= fun m => uniform S >>= fun s =>
      fixedTable T (Figure5DecapGuessROMGame.round P w pk sk fb m s A b)) =
      (issue >>= fun e => eval P w T pk sk d fb (logged e.1) (A e.1 e.2)) := by
    cases b <;> simp only [issue,Figure5DecapGuessROMGame.round,Bool.false_eq_true,if_false,if_true,fixed_bind,Figure5DecapGuessROMGame.fixed_draw,
      fixed_g1,fixed_g2,fixed_f,pure_bind,bind_assoc,fixed_post] <;> rfl
  simp_rw [same]
  have spent (e : (C×S)×SS) : eval P w T pk sk d fb (logged e.1)
      (delayed P w pk sk fb pre post e.1 e.2) = (pref >>= fun x => rest x e) := by
    unfold delayed
    rw [show ∀ (a : OracleComp (Full D R K SS C S) X) (k : X → OracleComp (Full D R K SS C S) Bool),
        eval P w T pk sk d fb (logged e.1) (a >>= k) =
          (eval P w T pk sk d fb (logged e.1) a >>= fun y => eval P w T pk sk d fb (logged e.1) (k y)) from
        fun a k => simulateQ_bind ..,eval_forward]
  simp_rw [spent]
  exact STChance.output_comm pref issue rest true

end
end Frodo.Security.Figure5Mask

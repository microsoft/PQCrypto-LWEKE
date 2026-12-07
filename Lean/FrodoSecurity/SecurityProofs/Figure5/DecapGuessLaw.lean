import SecurityProofs.Figure5.DecapGuess

/-! The capped CCA handler after the first challenge, and the zero-public-G₂ case. -/
namespace Frodo.Security.Figure5DecapGuess
open Games OracleComp OracleSpec Figure5Game Figure5DecapPatch Figure5DecapExclusion
open DeferredSampling USimulation
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {PK SK C M S D R K Z SS X : Type}

theorem hits_zero {I : Type} {O : OracleSpec I} (ref : Answer O) (mark : Mark O) (cost : I → ℕ)
    (safe : ∀ i (x : O.domain i), cost i = 0 → mark i x = false)
    (p : OracleComp O X) (budget : Within cost p 0) : probOutput (hits ref mark p) true = 0 := by
  induction p using OracleComp.inductionOn with
  | pure | failure => simp [hits,OracleComp.construct',probOutput_pure]
  | query_bind i x k ih =>
    have zero : cost i = 0 := Nat.le_zero.mp budget.1
    change probOutput (if mark i x then pure true else ref.impl (query i x) >>= _) true = 0
    rw [safe i x zero,if_neg (by decide : false ≠ true),probOutput_bind_eq_tsum]
    apply ENNReal.tsum_eq_zero.mpr
    intro y
    change _ * probOutput (hits ref mark (k y)) true = 0
    have b : Within cost (k y) (0-cost i) := budget.2 y
    rw [ih y (by simpa using b),mul_zero]

variable [DecidableEq C] [DecidableEq S] [Fintype M] [Nonempty M] [Fintype S] [Nonempty S]
  [Fintype Z] [Nonempty Z]

theorem reveal_zero (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (H : Tables D R K SS) (pk : PK) (sk : SK) (d : D) (fb : Z) (h : Hist 1 cap (C×S))
    (a : List Bool) (p : OracleComp (Full D R K SS C S) X) (budget : Within gCost p 0) :
    probOutput (reveal P w H pk sk d fb h a p) true = 0 := by
  apply hits_zero _ _ gCost _ p budget
  intro i x zero
  rcases i with (n|(⟨⟩|⟨⟩|⟨⟩))|(⟨⟩|⟨⟩) <;> simp_all [gCost,gmark]

variable [Fintype SS] [Nonempty SS]

/-- At a full one-user challenge cap, the history is constant. Every
explicit post-challenge action has exactly the actual Figure 4 semantics. -/
theorem eval_play (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (H : Tables D R K SS) (pk : PK) (sk : SK) (d : D) (fb : Z) (h : Hist 1 cap (C×S))
    (b : Bool) (p : OracleComp (Full D R K SS C S) X) (full : ¬(h.entries 0).length < cap) :
    let ks := fun _ : Fin 1 => (pk,sk,pk,fb,d)
    fixedTable H (Games.play (ccaHandler (saltedFO P w) ks b) p h) =
      eval P w H pk sk d fb h p >>= fun v => pure (v,h) := by
  intro ks
  induction p using OracleComp.inductionOn with
  | pure => simp [Games.play,eval]
  | failure => simp [Games.play,eval,fixedTable,StateT.run_failure']
  | query_bind i x k ih =>
    simp only [Games.play,simulateQ_query_bind,StateT.run_bind,Function.comp_apply,fixed_bind,eval,bind_assoc]
    rcases i with (n|(⟨⟩|⟨⟩|⟨⟩))|(⟨⟩|⟨⟩)
    · let q := OracleComp.lift (query (spec:=unifSpec) n x)
      change (fixedTable H ((liftM q : PublicComp (hashSpec D R K SS) _) >>= fun y => pure (y,h)) >>= _) = q >>= _
      have unif : fixedTable H (liftM q) = q := UChallengeGame.unif_forward _ _
      simp only [fixed_bind,unif,fixed_pure,bind_assoc,pure_bind]
      exact congrArg (fun f => q >>= f) (funext ih)
    · change (fixedTable H (hquery .G₁ x >>= fun y => pure (y,h)) >>= _) = pure (H.G₁ x) >>= _
      rw [fixed_bind, fixed_g1, pure_bind, fixed_pure, pure_bind, pure_bind]
      exact ih (H.G₁ x)
    · change (fixedTable H (hquery .G₂ x >>= fun y => pure (y,h)) >>= _) = pure (H.G₂ x) >>= _
      rw [fixed_bind, fixed_g2, pure_bind, fixed_pure, pure_bind, pure_bind]
      exact ih (H.G₂ x)
    · change (fixedTable H (hquery .F x >>= fun y => pure (y,h)) >>= _) = pure (H.F x) >>= _
      rw [fixed_bind, fixed_f, pure_bind, fixed_pure, pure_bind, pure_bind]
      exact ih (H.F x)
    · rename_i u
      cases u
      change Fin 1 at x
      have same : x = 0 := Subsingleton.elim _ _
      subst x
      change (fixedTable H (Games.challenge (0 : Fin 1) _ h) >>= _) = failure >>= _
      simp [Games.challenge,full,fixedTable]
    · obtain ⟨j,ct⟩ := x
      let dec := allowedDecaps (saltedFO (SS:=SS) P w) (fun _ : Fin 1 => (sk,pk,fb,d)) h j ct
      change (fixedTable H (dec >>= fun y => pure (y,h)) >>= _) = fixedTable H dec >>= _
      simp only [fixed_bind,fixed_pure,bind_assoc,pure_bind]
      exact congrArg (fun f => fixedTable H dec >>= f) (funext ih)

end
end Frodo.Security.Figure5DecapGuess

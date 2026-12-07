import SecurityProofs.Figure5.GameROM
import SecurityProofs.Figure5.GameSyntax
import SecurityProofs.Figure5.GameHybrid

/-! Marked Figure 5 programs share the two lazy G caches across ordinary and
challenge operations. The residual F program contains both ordinary and
hidden inputs, and interpreting its labels restores the literal operation
order of Figure 4 at all marked challenges. -/
namespace Frodo.Security.Figure5GameStage
open Games OracleComp OracleSpec SimOracle UChallenge UChallengeGame
open Figure5Game Figure5GameHybrid Figure5GameROM
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 500000
variable {D R K SS α X : Type} [SelectableType D] [SelectableType (R × K)]

def labels : QueryImpl (Marked D R K SS) (StateT (GCache D R K) (Prog (List Bool) SS)) :=
  stager (fun a => label (.inl a)) ++ₛₒ
    (⟨fun | query () a => liftM (label (.inr a))⟩ : QueryImpl (List Bool →ₒ SS) (StateT (GCache D R K) (Prog (List Bool) SS)))

def labelStage (p : Program D R K SS α) : Prog (List Bool) SS α :=
  (simulateQ labels p).run' ∅

private theorem stages_draw {I : Type} {H : OracleSpec I} (send : List Bool → PublicComp H SS)
    (p : ProbComp X) :
    simulateQ (stager send) (liftM p : PublicComp (hashSpec D R K SS) X) =
      (liftM (liftM p : PublicComp H X) : StateT (GCache D R K) (PublicComp H) X) := by
  induction p using OracleComp.inductionOn with
  | pure => simp
  | failure => simp
  | query_bind n a k ih =>
    change simulateQ _ (liftM (query (spec:=PublicOracles (hashSpec D R K SS)) (.inl n) a) >>=
      fun v => (liftM (k v) : PublicComp (hashSpec D R K SS) X)) = _
    rw [simulateQ_query_bind]
    simp only [Function.comp_def,ih]
    change (liftM (liftM (query (spec:=PublicOracles H) (.inl n) a) : PublicComp H _) >>=
      fun v => (liftM (liftM (k v) : PublicComp H X) : StateT (GCache D R K) (PublicComp H) X)) = _
    rw [← monadLift_bind]
    rfl

variable [Fintype SS] [Nonempty SS]

private theorem cached_faithful (b : Bool) (c : GCache D R K) (i : GIndex) (a : (GSpec D R K).domain i) :
    (cached (H:=FSpec SS) i a).run c =
      faithful b ((cached (H:=((List Bool ⊕ List Bool) →ₒ SS)) i a).run c) := by
  cases hit : c i a <;> simp only [StateT.run,cached,hit,faithful_bind,faithful_pure,faithful_draw]

private theorem faithful_coin (b : Bool) (n : ℕ) (a : Unit) :
    faithful (D:=List Bool) (K:=SS) b (UChallenge.coin n a) = UChallenge.coin n a := by
  exact faithful_draw b (OracleComp.lift (query (spec:=unifSpec) n a))

private theorem left_query (b : Bool) (c : GCache D R K) (j : ℕ ⊕ HashIndex)
    (a : (PublicOracles (hashSpec D R K SS)).domain j) :
    ((stager (H:=FSpec SS) UChallenge.read).impl (query j a)).run c =
      faithful b (((stager (fun a => label (.inl a)) : QueryImpl (PublicOracles (hashSpec D R K SS))
        (StateT (GCache D R K) (Prog (List Bool) SS))).impl (query j a)).run c) := by
  rcases j with n | (⟨⟩ | ⟨⟩ | ⟨⟩)
  · change (UChallenge.coin n a >>= fun v => pure (v,c)) = faithful b (UChallenge.coin n a >>= fun v => pure (v,c))
    simp only [faithful_bind,faithful_pure,faithful_coin]
  · exact cached_faithful b c .G₁ a
  · exact cached_faithful b c .G₂ a
  · change (UChallenge.read a >>= fun v => pure (v,c)) = faithful b (label (.inl a) >>= fun v => pure (v,c))
    simp only [faithful_bind,faithful_pure,faithful_ordinary]

private theorem one_query (b : Bool) (c : GCache D R K) (i : (ℕ ⊕ HashIndex) ⊕ Unit)
    (a : (Marked D R K SS).domain i) :
    (simulateQ (stager (H:=FSpec SS) UChallenge.read) (restore b (liftM (query (spec:=Marked D R K SS) i a)))).run c =
      faithful b ((labels.impl (query i a)).run c) := by
  rcases i with i | ⟨⟩
  · change (simulateQ (stager (H:=FSpec SS) UChallenge.read) (liftM (query (spec:=PublicOracles (hashSpec D R K SS)) i a))).run c = _
    rw [simulateQ_query]
    exact left_query b c i a
  · change (simulateQ (stager (H:=FSpec SS) UChallenge.read) (restore b (Figure5Game.hidden a : Program D R K SS SS))).run c =
      faithful b (label (.inr a) >>= fun v => pure (v,c))
    rw [restore_hidden]
    simp only [simulateQ_bind,simulateQ_pure,Function.comp_def,StateT.run_bind,
      stages_draw,StateT.run_monadLift,Figure5Game.originalQuery,simulateQ_query,
      StateT.run_pure,bind_assoc,pure_bind,faithful_bind,faithful_pure,faithful_hidden]
    rfl

/-- Restoring the marked syntax commutes with staging the two G hashes from
every initial G cache. The final cache is retained on both sides. -/
theorem restore_state (b : Bool) (p : Program D R K SS α) (c : GCache D R K) :
    (simulateQ (stager (H:=FSpec SS) UChallenge.read) (restore b p)).run c =
      faithful b ((simulateQ labels p).run c) := by
  induction p using OracleComp.inductionOn generalizing c with
  | pure => simp [restore_pure]
  | failure => simp [restore_failure,StateT.run_failure',faithful]
  | query_bind i a k ih =>
    rw [restore_bind,simulateQ_bind,StateT.run_bind,simulateQ_query_bind,StateT.run_bind,faithful_bind]
    rw [one_query]
    congr 1
    funext z
    exact ih z.1 z.2

/-- Equality as oracle programs. Ordinary and challenge F addresses are
therefore preserved even for adaptive inputs of arbitrary bitstring length. -/
theorem restore_stage (b : Bool) (p : Program D R K SS α) :
    stage (restore b p) = faithful b (labelStage p) := by
  simp only [stage,stageFrom,labelStage,StateT.run'_eq,map_eq_bind_pure_comp,
    Function.comp_def,faithful_bind,faithful_pure,restore_state]

end
end Frodo.Security.Figure5GameStage

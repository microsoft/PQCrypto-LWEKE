import SecurityProofs.Figure5.EarlierFinal
import Batteries.Tactic.OpenPrivate

/-! Exact partition of the selected overlap by the instruction on which it
stops. The raw three-oracle observer preserves the two shared G caches and the
previous ordinary and hidden F inputs. -/
namespace Frodo.Security.Figure5EarlierFinal
open OracleComp OracleSpec Games Figure5Game Figure5GameStage Figure5GameROM Figure5CrossReject
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 1600000
variable {D R K SS X Y : Type} [SelectableType D] [SelectableType (R×K)] [SelectableType SS]

open private Figure5ChallengeRepeat.step from SecurityProofs.Figure5.ChallengeRepeat

private theorem detect_draw (p : ProbComp X) (f : X → UChallenge.Prog Bits SS Y) (fc : FCache SS) (hid : Finset Bits) :
    win (UChallenge.detectTree (((liftM p : UChallenge.Prog Bits SS X) >>= f).run) fc hid) =
      win (p >>= fun x => UChallenge.detectTree (f x).run fc hid) := by
  induction p using OracleComp.inductionOn with
  | pure => simp
  | failure => simp [UChallenge.detectTree]
  | query_bind n t k ih =>
    change win ((OracleComp.lift (query (spec:=unifSpec) n t) : ProbComp _) >>= fun y =>
      UChallenge.detectTree (((liftM (k y) : UChallenge.Prog Bits SS X) >>= f).run) fc hid) = _
    rw [bind_assoc]; exact draw_eq _ _ _ ih

theorem marked_partition (p : Program D R K SS X) (gc : GCache D R K) (fc : FCache SS) (hid : Finset Bits) :
    win (UChallenge.detectTree ((simulateQ labels p).run' gc).run fc hid) =
      win (observe early p gc fc hid) + win (observe later p gc fc hid) := by
  induction p using OracleComp.inductionOn generalizing gc fc hid with
  | pure | failure => simp [observe,OracleComp.construct',UChallenge.detectTree,StateT.run'_eq]
  | query_bind i x k ih =>
    rw [observe_query,observe_query]
    apply (congrArg (fun q : UChallenge.Prog Bits SS X => win (UChallenge.detectTree q.run fc hid))
      (Figure5ChallengeRepeat.step i x k gc)).trans
    rcases i with (n | (⟨⟩|⟨⟩|⟨⟩)) | ⟨⟩
    · change win (UChallenge.detectTree (((UChallenge.coin n x >>= fun v => pure (v,gc)) >>= _).run) fc hid) = _
      simp only [bind_assoc,pure_bind]
      exact split_draw _ _ _ _ (fun v => ih v gc fc hid)
    · change win (UChallenge.detectTree (((cached (H:=((Bits ⊕ Bits) →ₒ SS)) .G₁ x).run gc >>= _).run) fc hid) =
        win (match gc .G₁ x with | some v => _ | none => _) + win (match gc .G₁ x with | some v => _ | none => _)
      cases hx : gc .G₁ x with
      | some v => simpa only [StateT.run,cached,hx,pure_bind] using ih v gc fc hid
      | none =>
        simp only [StateT.run,cached,hx,bind_assoc,pure_bind,detect_draw]
        exact split_draw _ _ _ _ (fun v => ih v _ fc hid)
    · change win (UChallenge.detectTree (((cached (H:=((Bits ⊕ Bits) →ₒ SS)) .G₂ x).run gc >>= _).run) fc hid) =
        win (match gc .G₂ x with | some v => _ | none => _) + win (match gc .G₂ x with | some v => _ | none => _)
      cases hx : gc .G₂ x with
      | some v => simpa only [StateT.run,cached,hx,pure_bind] using ih v gc fc hid
      | none =>
        simp only [StateT.run,cached,hx,bind_assoc,pure_bind,detect_draw]
        exact split_draw _ _ _ _ (fun v => ih v _ fc hid)
    · change Bits at x
      change win (UChallenge.detectTree (((UChallengeGame.label (D:=Bits) (K:=SS) (.inl x) >>= fun v => pure (v,gc)) >>= _).run) fc hid) = _
      simp only [advance,bind_assoc,pure_bind]
      change win (UChallenge.detectTree (.roll (.query (spec:=PublicOracles ((Bits ⊕ Bits) →ₒ SS)) (.inr ()) (.inl x)) _) fc hid) = _
      rw [UChallenge.detectTree]
      by_cases old : x∈hid
      · simp [old,early,later]
      · simp only [old,if_false]
        cases fc () x with
        | some v => exact ih v gc fc hid
        | none => exact split_draw _ _ _ _ (fun v => ih v gc _ hid)
    · change Bits at x
      change win (UChallenge.detectTree (((UChallengeGame.label (D:=Bits) (K:=SS) (.inr x) >>= fun v => pure (v,gc)) >>= _).run) fc hid) = _
      simp only [advance,bind_assoc,pure_bind]
      change win (UChallenge.detectTree (.roll (.query (spec:=PublicOracles ((Bits ⊕ Bits) →ₒ SS)) (.inr ()) (.inr x)) _) fc hid) = _
      rw [UChallenge.detectTree]
      by_cases old : x∈hid
      · simp [old,early,later]
      · simp only [old,if_false,false_or]
        split
        · simp [early,later]
        · exact split_draw _ _ _ _ (fun v => ih v gc fc _)

end
end Frodo.Security.Figure5EarlierFinal

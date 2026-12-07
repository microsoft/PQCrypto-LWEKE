import SecurityProofs.AppendixC.NoiseINDLift
import Batteries.Tactic.OpenPrivate

/-! The recovery test for corrected Lemma 2 can run without knowing the
common expansion table. It forwards expansion reads through sampling the
private plaintext tape, enforcing the challenge cap and adding public salts. -/
namespace Frodo.Security.NoiseINDWin
open Games OracleComp OracleSpec STChallenge
open NoiseINDLift (Ext live freeze run Step)
open NoiseTape (Tables Seed)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section

variable {p : Profile} {I : Type} {G : OracleSpec I} {A Y M C S X : Type} {u cap : ℕ}
private abbrev Src (G : OracleSpec I) (A Y : Type) := PublicOracles G ++ₒ (A →ₒ Y)
abbrev IND (G : OracleSpec I) (u : ℕ) (M C : Type) := PublicOracles G ++ₒ cpaSpec u M C

private def outcome {J : Type} {O : OracleSpec J} : Option Bool → OracleComp O Bool
  | none => failure
  | some b => pure b

private def cappedStep (idx : A → Fin u) (ask : (a : A) → Fin cap → INDComp G u M C Y)
    (stop : Option Bool) : Step (Src G A Y) (IND G u M C) (Counter u cap) Bool
  | .inl i,x,h => do
    let v ← OracleComp.lift (query (spec:=IND G u M C) (.inl i) x)
    return .inr (v,h)
  | .inr (),a,h => if room : (h.entries (idx a)).length < cap then do
      let v ← ask a ⟨_,room⟩
      return .inr (v,h.record (idx a) () room)
    else match stop with | none => failure | some b => pure (.inl b)

private def capped (idx : A → Fin u) (ask : (a : A) → Fin cap → INDComp G u M C Y)
    (stop : Option Bool) (done : X → Counter u cap → Bool)
    (q : OracleComp (Ext p (Src G A Y)) X) (st : Counter u cap) :
    OracleComp (Ext p (IND G u M C)) Bool :=
  run (fun x h => pure (done x h)) (fun _ => outcome stop)
    (fun i x h => live (cappedStep idx ask stop i x h)) q st

private theorem freeze_capped (T : Tables p) (idx : A → Fin u) (ask : (a : A) → Fin cap → INDComp G u M C Y)
    (stop : Option Bool) (done : X → Counter u cap → Bool)
    (std : OracleComp (Src G A Y) X → Counter u cap → INDComp G u M C Bool)
    (ret : ∀ x st, pure (done x st) = std (pure x) st)
    (abort : ∀ st, outcome stop = std failure st)
    (pub : ∀ i (x : (PublicOracles G).domain i) (k : (PublicOracles G).range i → OracleComp (Src G A Y) X) st,
      (OracleComp.lift (query (spec:=IND G u M C) (.inl i) x) >>= fun y => std (k y) st) =
        std (OracleComp.lift (query (spec:=Src G A Y) (.inl i) x) >>= k) st)
    (lr : ∀ (a : A) (k : Y → OracleComp (Src G A Y) X) st,
      (if room : (st.entries (idx a)).length < cap then
        ask a ⟨_,room⟩ >>= fun y => std (k y) (st.record (idx a) () room)
      else outcome stop) =
        std (OracleComp.lift (query (spec:=Src G A Y) (.inr ()) a) >>= k) st)
    (q : OracleComp (Ext p (Src G A Y)) X) (st : Counter u cap) :
    freeze T (capped idx ask stop done q st) = std (freeze T q) st := by
  apply NoiseINDLift.freeze_run
  · exact ret
  · intro h; cases stop <;> exact abort h
  · intro i x k h
    rw [NoiseINDLift.freeze_live]
    rcases i with i|⟨⟩
    · simpa only [cappedStep,bind_assoc,pure_bind] using pub i x k h
    · rw [← lr x k h]
      simp only [cappedStep]
      split
      · simp only [bind_assoc,pure_bind]
      · cases stop <;> simp [outcome]

private def choose (t : Tape u cap M) (dummy : M) (j : Fin u) (n : Fin cap) :
    INDComp G u M C C := OracleComp.lift (query (spec:=IND G u M C) (.inr ()) (j,dummy,t j n))

private def recover (t : Tape u cap M) (dummy : M)
    (q : OracleComp (Ext p (PublicOracles G ++ₒ OWSpec u C)) (Fin u × M)) (h : Counter u cap) :=
  capped id (choose t dummy) none (STChallenge.found t) q h

private theorem freeze_recover (T : Tables p) (t : Tape u cap M) (dummy : M)
    (q : OracleComp (Ext p (PublicOracles G ++ₒ OWSpec u C)) (Fin u × M)) (h : Counter u cap) :
    freeze T (recover t dummy q h) = STChallenge.compileAt t dummy (freeze T q) h := by
  apply freeze_capped
  · intros; rfl
  · intros; rfl
  · intros; rfl
  · intros; rfl

private def queryLR (x : Fin u × M × M) (_ : Fin cap) : INDComp G u M C C :=
  OracleComp.lift (query (spec:=IND G u M C) (.inr ()) x)

private def finish (q : OracleComp (Ext p (IND G u M C)) Bool) (h : Counter u cap) :=
  capped Prod.fst queryLR (some false) (fun z _ => z) q h

private theorem freeze_finish (T : Tables p) (q : OracleComp (Ext p (IND G u M C)) Bool) (h : Counter u cap) :
    freeze T (finish q h) = STSearchTotal.finish (freeze T q) h := by
  apply freeze_capped
  · intros; rfl
  · intros; rfl
  · intros; rfl
  · rintro ⟨j,m₀,m₁⟩ k st; rfl

variable [Fintype M] [Nonempty M] [Fintype S] [Nonempty S]

private def saltLR (x : Fin u × M × M) (n : Fin cap) : INDComp G u M C (C × S) := do
  let s ← (liftM (Games.uniform S) : PublicComp G S).liftComp (IND G u M C)
  return (← queryLR x n,s)

private def unsalt (q : OracleComp (Ext p (IND G u M (C × S))) Bool) (h : Counter u cap) :=
  capped Prod.fst saltLR none (fun z _ => z) q h

open private compile from SecurityProofs.AppendixC.SaltPostprocess in
private theorem freeze_unsalt (T : Tables p) (q : OracleComp (Ext p (IND G u M (C × S))) Bool) (h : Counter u cap) :
    freeze T (unsalt q h) = compile (liftM (Games.uniform S) : PublicComp G S) (freeze T q) h := by
  apply freeze_capped
  · intros; rfl
  · intros; rfl
  · intros; rfl
  · rintro ⟨j,m₀,m₁⟩ k st
    change (if room : (st.entries j).length < cap then _ else _) = (if room : (st.entries j).length < cap then _ else _)
    split
    · simp only [saltLR,bind_assoc,pure_bind]; rfl
    · rfl

def winAt (dummy : M)
    (q : OracleComp (Ext p (PublicOracles G ++ₒ OWSpec u (C × S))) (Fin u × M))
    (cap : ℕ) : OracleComp (Ext p (IND G u M C)) Bool :=
  unsalt (finish (do
    let t ← live ((liftM (Games.uniform (Tape u cap M)) : PublicComp G _).liftComp (IND G u M (C × S)))
    recover t dummy q Hist.empty) (Hist.empty : Counter u cap)) (Hist.empty : Counter u cap)

theorem freeze_winAt (T : Tables p) (dummy : M)
    (q : OracleComp (Ext p (PublicOracles G ++ₒ OWSpec u (C × S))) (Fin u × M))
    (cap : ℕ) (pub : Fin u → PK) :
    freeze T (winAt dummy q cap) =
      SaltPostprocess.reduce cap (liftM (Games.uniform S) : PublicComp G S)
        (fun ks => STSearchTotal.finish
          (STChallenge.reduction (cap:=cap) dummy (fun _ => freeze T q) ks) (Hist.empty : Counter u cap)) pub := by
  unfold winAt
  rw [freeze_unsalt,freeze_finish]
  simp only [NoiseINDLift.freeze_bind,NoiseINDLift.freeze_live,freeze_recover]
  rfl

end
end Frodo.Security.NoiseINDWin

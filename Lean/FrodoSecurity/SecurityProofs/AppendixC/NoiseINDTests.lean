import SecurityProofs.AppendixC.NoiseINDLift
import SecurityProofs.AppendixC.NoiseOWSelectLaw
import Batteries.Tactic.OpenPrivate

/-! Lift the public re-encryption test and the private G cache to an ordinary
IND attacker which can query the shared seed-expansion service. -/
namespace Frodo.Security.NoiseINDTests
open Games OracleComp OracleSpec STChallenge STCoinReplace NoiseTape
open NoiseINDLift (Ext Step run freeze)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
variable {p : Profile} {Z PK SK M S C R D α : Type}

abbrev Body (u : ℕ) (M S R C : Type) := PublicOracles (H M S R) ++ₒ OWSpec u (C × S)
abbrev IND {J : Type} (G : OracleSpec J) (u : ℕ) (M C : Type) := PublicOracles G ++ₒ cpaSpec u M C

private def publicStep [DecidableEq C] (P : Model p Z PK SK C M) (keys : Fin u → PK) :
    Step (Full u M S C (Seed p)) (Ext p (Body u M S (Seed p) C)) Unit α
  | .inl i, x, _ => do
    let y ← NoiseINDLift.live (OracleComp.lift (query (spec:=Body u M S (Seed p) C) (.inl i) x))
    return .inr (y,())
  | .inr (.inl ()), j, _ => do
    let ct ← NoiseINDLift.live (OracleComp.lift (query (spec:=Body u M S (Seed p) C) (.inr ()) j))
    return .inr (ct,())
  | .inr (.inr ()), (j,m,c,s), _ => do
    let seed ← NoiseINDLift.live (OracleComp.lift (query (spec:=Body u M S (Seed p) C) (.inl (.inr ())) (m,s)))
    let noise ← NoiseINDLift.row .enc seed
    return .inr (decide (c = P.enc (keys j) m noise),())

def check [DecidableEq C] (P : Model p Z PK SK C M) (keys : Fin u → PK)
    (a : OracleComp (Calls p u M S C) α) : OracleComp (Ext p (Body u M S (Seed p) C)) α :=
  run (fun x _ => pure x) (fun _ => failure) (publicStep P keys) a ()

theorem freeze_calls (T : Tables p) (a : OracleComp (Calls p u M S C) α) :
    NoiseINDLift.freeze T a = NoiseTape.freeze T a := by
  induction a using OracleComp.inductionOn with
  | pure | failure => rfl
  | query_bind i x k ih =>
    rw [NoiseINDLift.freeze_bind,NoiseOWSelectLaw.freeze_bind]
    cases i <;> congr 1 <;> exact funext ih

theorem freeze_check [DecidableEq C] (T : Tables p) (P : Model p Z PK SK C M) (keys : Fin u → PK)
    (a : OracleComp (Calls p u M S C) α) :
    freeze T (check P keys a) = STCoinReplace.compile (base P T) keys (NoiseTape.freeze T a) := by
  unfold check
  rw [← freeze_calls]
  apply NoiseINDLift.freeze_run (std:=fun q _ => STCoinReplace.compile (base P T) keys q)
  · intro x st; rfl
  · intro st; rfl
  · intro i x k st
    rcases i with i | (⟨⟩|⟨⟩)
    · simp only [publicStep,NoiseINDLift.freeze_bind,NoiseINDLift.freeze_live]
      change ((_ >>= fun y => pure (Sum.inr (y,()) : α ⊕ _)) >>= _) = _
      simp only [bind_assoc,pure_bind]; rfl
    · simp only [publicStep,NoiseINDLift.freeze_bind,NoiseINDLift.freeze_live]
      change ((_ >>= fun y => pure (Sum.inr (y,()) : α ⊕ _)) >>= _) = _
      simp only [bind_assoc,pure_bind]; rfl
    · obtain ⟨j,m,c,s⟩ := x
      simp only [publicStep,NoiseINDLift.freeze_bind,NoiseINDLift.freeze_live,NoiseINDLift.freeze_row,pure_bind]
      change ((_ >>= fun seed => pure (Sum.inr (decide (c = P.enc (keys j) m (T .enc seed)),()) : α ⊕ _)) >>= _) = _
      simp only [bind_assoc,pure_bind]; rfl

variable [DecidableEq D] [SelectableType R]

private def cacheStep : Step (IND (D →ₒ R) u M C) (IND STBaseIND.Trivial u M C) (UChallenge.Cache D R) α
  | .inl (.inl n), t, st => do
    let v ← OracleComp.lift (query (spec:=IND STBaseIND.Trivial u M C) (.inl (.inl n)) t)
    return .inr (v,st)
  | .inr (), t, st => do
    let c ← OracleComp.lift (query (spec:=IND STBaseIND.Trivial u M C) (.inr ()) t)
    return .inr (c,st)
  | .inl (.inr ()), a, st => match st () a with
    | some v => pure (.inr (v,st))
    | none => do
      let v ← (liftM ($ᵗ R) : PublicComp STBaseIND.Trivial R).liftComp (IND STBaseIND.Trivial u M C)
      return .inr (v,st.cacheQuery () a v)

def cache (q : OracleComp (Ext p (IND (D →ₒ R) u M C)) α) (st : UChallenge.Cache D R) :
    OracleComp (Ext p (IND STBaseIND.Trivial u M C)) α :=
  run (fun x _ => pure x) (fun _ => failure) (fun i x s => NoiseINDLift.live (cacheStep i x s)) q st

open private at_get from SecurityProofs.AppendixC.STBaseINDCache

theorem freeze_cache (T : Tables p) (q : OracleComp (Ext p (IND (D →ₒ R) u M C)) α) (st : UChallenge.Cache D R) :
    freeze T (cache q st) = STBaseIND.cacheAt (freeze T q) st := by
  apply NoiseINDLift.freeze_run
  · intro x st; rfl
  · intro st; rfl
  · intro i x k st
    rw [NoiseINDLift.freeze_live]
    rcases i with (n|⟨⟩)|⟨⟩
    · simp only [cacheStep,bind_assoc,pure_bind]; rfl
    · rw [at_get]
      cases h : st () x <;> simp only [cacheStep,h,bind_assoc,pure_bind]
    · simp only [cacheStep,bind_assoc,pure_bind]; rfl

end
end Frodo.Security.NoiseINDTests

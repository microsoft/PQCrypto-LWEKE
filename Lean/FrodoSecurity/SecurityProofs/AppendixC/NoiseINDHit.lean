import SecurityProofs.AppendixC.NoiseINDTests

/-! Stop on a shared G address while forwarding the original participant's
seed requests. All candidate messages and salts are drawn privately. -/
namespace Frodo.Security.NoiseINDTests
open Games OracleComp OracleSpec STChallenge STCoinReplace NoiseTape
open NoiseINDLift (Ext Step run freeze)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
variable {p : Profile} {M S C R α : Type} [DecidableEq M] [DecidableEq S]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S]
private abbrev Log (u cap : ℕ) (M S : Type) := Counter u cap × Finset (M × S) × Finset (M × S)

private def hitStep (dummy : M) :
    Step (Body u M S R C) (IND (H M S R) u M C) (Log u cap M S) Bool
  | .inl (.inl n), x, st => do
    let v ← OracleComp.lift (query (spec:=IND (H M S R) u M C) (.inl (.inl n)) x)
    return .inr (v,st)
  | .inl (.inr ()), a, (ctr,seen,hid) =>
    if a ∈ hid then pure (.inl true) else do
      let v ← OracleComp.lift (query (spec:=IND (H M S R) u M C) (.inl (.inr ())) a)
      return .inr (v,ctr,insert a seen,hid)
  | .inr (), j, (ctr,seen,hid) =>
    if room : (ctr.entries j).length < cap then do
      let a ← (STEventIND.pairDraw (M:=M) (S:=S) (R:=R)).liftComp (IND (H M S R) u M C)
      if a ∈ seen ∨ a ∈ hid then return .inl true
      let c ← OracleComp.lift (query (spec:=IND (H M S R) u M C) (.inr ()) (j,dummy,a.1))
      return .inr ((c,a.2),ctr.record j () room,seen,insert a hid)
    else pure (.inl false)

def hitAt (dummy : M) (q : OracleComp (Ext p (Body u M S R C)) α) (cap : ℕ) :
    OracleComp (Ext p (IND (H M S R) u M C)) Bool :=
  run (fun _ _ => pure false) (fun _ => pure false) (fun i x s => NoiseINDLift.live (hitStep dummy i x s)) q
    ((Hist.empty : Counter u cap),∅,∅)

theorem freeze_hitAt [DecidableEq C] [SelectableType R] (T : Tables p) (dummy : M)
    (q : OracleComp (Ext p (Body u M S R C)) α) (cap : ℕ) :
    freeze T (hitAt dummy q cap) =
      STEventIND.reductionAt dummy (freeze T q) (Hist.empty : Counter u cap) ∅ ∅ := by
  apply NoiseINDLift.freeze_run (std:=fun q (st : Log u cap M S) => STEventIND.reductionAt dummy q st.1 st.2.1 st.2.2)
  · intro x st; rfl
  · intro st; rfl
  · intro i x k st
    obtain ⟨ctr,seen,hid⟩ := st
    rw [NoiseINDLift.freeze_live]
    rcases i with (n|⟨⟩)|⟨⟩
    · simp only [hitStep,bind_assoc,pure_bind]; rfl
    · by_cases h : x ∈ hid
      · simp only [hitStep,if_pos h,pure_bind]
        change _ = (if x ∈ hid then _ else _)
        rw [if_pos h]
      · simp only [hitStep,if_neg h,bind_assoc,pure_bind]
        change _ = (if x ∈ hid then _ else _)
        rw [if_neg h]; rfl
    · by_cases h : (ctr.entries x).length < cap
      · simp only [hitStep,dif_pos h,bind_assoc]
        change _ = (if room : (ctr.entries x).length < cap then _ else _)
        rw [dif_pos h]
        congr 1
        funext a
        by_cases e : a ∈ seen ∨ a ∈ hid <;> simp only [e,if_true,if_false,bind_assoc,pure_bind] <;> rfl
      · simp only [hitStep,dif_neg h,pure_bind]
        change _ = (if room : (ctr.entries x).length < cap then _ else _)
        rw [dif_neg h]

end
end Frodo.Security.NoiseINDTests

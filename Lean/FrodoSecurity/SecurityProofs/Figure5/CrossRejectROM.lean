import SecurityProofs.Figure5.CrossRejectGame

/-! Closed, profile-specific stopping experiment for the postchallenge
fallback-address replay. It shares the setup's G₁ cache, the lazy joint G₂
oracle and the final-hash lookup history between all users. -/
namespace Frodo.Security.Figure5CrossReject
open Games OracleComp OracleSpec SimOracle Figure5Game
open Frodo.KEM (Profile)
open Figure5Profile (Pub Body Field)
open scoped Classical ENNReal
noncomputable section

structure Aux (D SS : Type) where
  digest : Bits → Option D
  ordinary : Bits → Option SS
  hidden : Finset Bits

/-- Stop at all other first-overlap causes by aborting this event-specific
trace. A first eligible postchallenge ordinary read is scored by replayPlay
before this handler is called. -/
def stopped [SelectableType D] [SelectableType SS] : Replies D R K SS (Aux D SS) :=
  fun i x st => match i,x with
    | .inl (.inl n),t => do
        let v ← OracleComp.lift (query (spec:=unifSpec) n t)
        return (v,st)
    | .inl (.inr .G₁),a => match st.digest a with
      | some d => pure (d,st)
      | none => do let d ← $ᵗ D; return (d,{st with digest := Function.update st.digest a (some d)})
    | .inl (.inr .F),a =>
      if a ∈ st.hidden then failure else match st.ordinary a with
        | some v => pure (v,st)
        | none => do let v ← $ᵗ SS; return (v,{st with ordinary := Function.update st.ordinary a (some v)})
    | .inr (),a =>
      if a ∈ st.hidden ∨ (st.ordinary a).isSome then failure else do
        let v ← $ᵗ SS
        return (v,{st with hidden := insert a st.hidden})
    | .inl (.inr .G₂),_ => failure

attribute [local instance] bytesSampler pairSampler

/-- Key setup is the multiuser Figure 5 sampler itself. It calls G₁ on
public keys, and its ordinary F and G₂ caches start empty in the subsequent
challenge phase. -/
def keySetup (p : Profile) (pr : Frodo.Ietf.Primitives) (u : ℕ) :
    ProbComp (ProfileKeys p u × Aux (Field p) (Field p)) := do
  let P := Figure5Profile.pke p pr
  let w := Figure5Profile.wire p
  let keys := drawKeys (saltedFO (SS:=Field p) P w).keygen u
  let (ks,c) ← (simulateQ (idOracle ++ₛₒ randomOracle : QueryImpl (PublicOracles (hashSpec (Field p)
    (Figure5Profile.Seed p) (Field p) (Field p))) (StateT (hashSpec (Field p) (Figure5Profile.Seed p) (Field p) (Field p)).QueryCache ProbComp)) keys).run ∅
  return (ks,⟨c .G₁,fun _ => none,∅⟩)

def experiment (p : Profile) (pr : Frodo.Ietf.Primitives) (u cap : ℕ)
    (A : Figure5Profile.Attacker p u) : ProbComp Bool := do
  let (ks,st) ← keySetup p pr u
  replayPlay p pr u cap ks A stopped st

theorem experiment_bound (p : Profile) (pr : Frodo.Ietf.Primitives) (u cap qG qD : ℕ)
    (A : Figure5Profile.Attacker p u) (hg : ∀ pub, USimulation.Within publicG₂ (A pub) qG)
    (hd : ∀ pub, USimulation.Within decapsCost (A pub) qD) :
    (probOutput (experiment p pr u cap A) true).toReal ≤
      ((qG+qD+u*cap:ℕ):ℝ) * (u / (Fintype.card (Field p):ℝ)) := by
  apply STChance.bounded_continuation (keySetup p pr u) _ _ (by positivity)
  exact fun ⟨ks,st⟩ => replayPlay_bound p pr u cap qG qD ks A stopped st hg hd

end
end Frodo.Security.Figure5CrossReject

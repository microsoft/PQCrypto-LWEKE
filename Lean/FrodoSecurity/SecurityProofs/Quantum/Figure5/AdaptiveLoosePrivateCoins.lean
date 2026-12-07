import SecurityProofs.Quantum.Figure5.AdaptiveLooseMixture

/-! Auxiliary multi-user simulation coins belong to the PKE tester. Moving
them past the challenge encryption gives the same complete Boolean game. -/
namespace Frodo.Security.Figure5MeasuredCCA.Loose.Context
open Frodo Figure5Profile Figure5QuantumCPA QuantumDecapInstrument Sequence
open Figure5MixtureSecurity SHAKEMatrix Figure5Expansion QuantumAdaptiveLoose
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance 2000] Figure5MeasuredCCA.deriveEq
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
set_option linter.unusedSectionVars false
set_option maxHeartbeats 200000
set_option maxRecDepth 6500
variable {p : Profile} {E Z : Type} [Fintype E] [Fintype Z] [LinearOrder (Derive p)]

def privateTester (base : Ietf.Primitives) (μ : PMF E) (A : StrategyFamily p E Z) (T : Table p) :
    Figure5FreshPKE.Tester p (Pub p × Field p) where
  choose := Figure5External.Shared.pick
  guess st ct := μ.bind fun e =>
    (mixedTester (fun fb => extend (Prefix.family (primitives p base T) (A e T) fb))).guess st ct

private theorem tester_branch (base : Ietf.Primitives) (μ : PMF E) (A : StrategyFamily p E Z)
    (T : Table p) (keys : PMF (Pub p)) (b : Bool) :
    let pr := primitives p base T
    seededBranch pr keys (privateTester base μ A T) b =
      μ.bind fun e => seededBranch pr keys (mixedTester (fun fb => extend (Prefix.family pr (A e T) fb))) b := by
  intro pr
  let guess := fun e => (mixedTester (fun fb => extend (Prefix.family pr (A e T) fb))).guess
  change (keys.bind fun pk => (Figure5External.Shared.pick pk).bind fun t => (flat (Seed p)).bind fun r =>
    μ.bind fun e => guess e t.2.2 ((pke p pr).encrypt pk (if b then t.2.1 else t.1) r)) =
      μ.bind fun e => keys.bind fun pk => (Figure5External.Shared.pick pk).bind fun t => (flat (Seed p)).bind fun r =>
        guess e t.2.2 ((pke p pr).encrypt pk (if b then t.2.1 else t.1) r)
  conv_rhs => rw [PMF.bind_comm]
  congr 1; funext pk
  conv_rhs => rw [PMF.bind_comm]
  congr 1; funext t
  apply PMF.bind_comm

def privateBranch (base : Ietf.Primitives) (μ : PMF E) (A : StrategyFamily p E Z) (b : Bool) :=
  (tableLaw p).bind fun T => let pr := primitives p base T
    seededBranch pr (seededKeys p pr) (privateTester base μ A T) b

private theorem branch_eq (base : Ietf.Primitives) (μ : PMF E) (A : StrategyFamily p E Z) (b : Bool) :
    privateBranch base μ A b =
    sharedBranch (law p μ) (fun h : E × Table p => primitives p base h.2)
      (fun h => seededKeys p (primitives p base h.2))
      (fun h fb => extend (Prefix.family (primitives p base h.2) (A h.1 h.2) fb)) b := by
  simp only [privateBranch,tester_branch,sharedBranch,law,PMF.bind_bind,PMF.bind_map]
  rw [PMF.bind_comm]
  rfl

def privateGame (base : Ietf.Primitives) (μ : PMF E) (A : StrategyFamily p E Z) :=
  (flat Bool).bind fun b => (privateBranch base μ A b).map fun t => t==b

theorem advantage_eq (base : Ietf.Primitives) (μ : PMF E) (A : StrategyFamily p E Z) :
    advantage base μ A = 2*|Hybrid.win (privateGame base μ A)-1/2| := by
  simp only [advantage,sharedAdv,sharedGame,privateGame,branch_eq]

end
end Frodo.Security.Figure5MeasuredCCA.Loose.Context

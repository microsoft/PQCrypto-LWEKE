import SecurityProofs.Quantum.Figure5.LimitedReversible
import SecurityProofs.Quantum.MultiWin

/-! The multi-user reduction can use the finite binary-field seeds for both
public random functions in each ordinary PKE tester. The public expansion
continues to be shared by that tester and its single PKE challenge. -/
namespace Frodo.Security.Figure5LimitedHash
open Frodo Figure5Profile Figure5QuantumCPA QuantumPuncture Figure5MixtureSecurity SHAKEMatrix Figure5Expansion
open Figure5MeasuredCCA Figure5MeasuredCCA.Loose QuantumAdaptiveLoose QuantumMultiSource QuantumMultiSecurity
open QuantumMultiBudget QuantumMultiCoins
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
attribute [local instance 2000] Figure5MeasuredCCA.deriveEq
set_option linter.unusedSectionVars false
set_option maxRecDepth 6000
set_option maxHeartbeats 180000
variable {p : Profile} {Z E : Type} [Fintype Z] [Fintype E] [LinearOrder (Derive p)]

def contextTester (base : Ietf.Primitives) (μ : PMF E) (A : Context.StrategyFamily p E Z) (B : QROM.Budget)
    (T : Table p) : Figure5FreshPKE.Tester p (Pub p × Field p) where
  choose := Figure5External.Shared.pick
  guess st c := μ.bind fun e => (flat (Field p)).bind fun fb =>
    (seededTester (primitives p base T) (A e T) fb B).guess st c

theorem contextTester_eq (base : Ietf.Primitives) (μ : PMF E) (A : Context.StrategyFamily p E Z) (B : QROM.Budget)
    (T : Table p) (cap : ∀ e,boundedStrategy (A e T) B) : contextTester base μ A B T=Context.privateTester base μ A T := by
  unfold contextTester Context.privateTester mixedTester
  simp only [fun e fb => tester_eq (primitives p base T) (A e T) fb B (cap e)]

def contextGame (base : Ietf.Primitives) (μ : PMF E) (A : Context.StrategyFamily p E Z) (B : QROM.Budget) :=
  (flat Bool).bind fun b => ((tableLaw p).bind fun T => let pr := primitives p base T
    seededBranch pr (seededKeys p pr) (contextTester base μ A B T) b).map fun v => v==b

theorem contextGame_eq (base : Ietf.Primitives) (μ : PMF E) (A : Context.StrategyFamily p E Z) (B : QROM.Budget)
    (cap : ∀e T,boundedStrategy (A e T) B) : contextGame base μ A B=Context.privateGame base μ A := by
  simp only [contextGame,Context.privateGame,Context.privateBranch,
    fun T => contextTester_eq base μ A B T (fun e=>cap e T)]

variable {u : ℕ}
def slotBias (base : Ietf.Primitives) (ψ : (Fin u→Pub p)→State Z) (unit : ∀pks,‖ψ pks‖=1)
    (A : Controller p Z u) {cap : ℕ} (j : Fin u) (s : Fin cap) (B : QROM.Budget) :=
  2*|Hybrid.win (contextGame base (flat (OtherCoins p j)) (participant base ψ unit A j s) B)-1/2|

theorem fair_security_queries (base : Ietf.Primitives) (ψ : (Fin u→Pub p)→State Z) (unit : ∀pks,‖ψ pks‖=1)
    (A : Controller p Z u) (cap q qD : ℕ) (calls : ∀view,USimulation.Within slotWeight (A view) q)
    (decaps : ∀view,USimulation.Within Figure5UserBudget.countDecaps (A view) qD)
    (admissible : successful base ψ A cap false=1) :
    let B := queryBudget p q qD u cap
    2*|fairWin base ψ A cap-1/2| ≤ ∑j : Fin u,∑s : Fin cap,Context.bound p B (slotBias base ψ unit A j s B) := by
  intro B
  rw [normalized base ψ A cap admissible]
  have h := multi_security_queries base ψ unit A cap q qD calls decaps
  have eq (j : Fin u) (s : Fin cap) : slotBias base ψ unit A j s B=slotAdv base ψ unit A j s := by
    unfold slotBias slotAdv
    rw [contextGame_eq _ _ _ B (fun os T => participant_budget base ψ unit A j s q qD calls decaps os T)]
  simpa only [eq] using h

end
end Frodo.Security.Figure5LimitedHash

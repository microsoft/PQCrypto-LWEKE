import SecurityProofs.Quantum.MultiRandomTester
import SecurityProofs.Quantum.MultiSeededHash

/-! Bounded-independence public hashes in the final, randomized multi-user
PKE reduction. The equality is of the testers, including their Boolean
output distributions at each external public key and challenge ciphertext. -/
namespace Frodo.Security.QuantumMultiSecurity
open Frodo Figure5Profile Figure5QuantumCPA Figure5MeasuredCCA Figure5MixtureSecurity
open QuantumMultiSource QuantumMultiCoins QuantumPuncture SHAKEMatrix Figure5Expansion QuantumAdaptiveLoose
open QuantumMultiBudget USimulation
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance 2000] Figure5MeasuredCCA.deriveEq
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
set_option linter.unusedSectionVars false
set_option maxRecDepth 6500
variable {p : Profile} {u cap : ℕ} {Z : Type} [Fintype Z] [LinearOrder (Derive p)]

def limitedSlot (base : Ietf.Primitives) (ψ : (Fin u → Pub p) → State Z)
    (unit : ∀pks,‖ψ pks‖=1) (A : Controller p Z u) (i : Fin u × Fin cap) (B : QROM.Budget) :
    Tester p :=
  Figure5LimitedHash.contextTester base (flat (OtherCoins p i.1)) (participant base ψ unit A i.1 i.2) B

def limitedTester (base : Ietf.Primitives) (ψ : (Fin u → Pub p) → State Z)
    (unit : ∀pks,‖ψ pks‖=1) (A : Controller p Z u) (cap : ℕ) (B : QROM.Budget) : Tester p :=
  if ok : Nonempty (Fin u × Fin cap) then
    letI := ok
    mixed (flat (Fin u × Fin cap)) (fun i => limitedSlot base ψ unit A i B)
  else fun _ => ⟨Figure5External.Shared.pick,fun _ _ => PMF.pure false⟩

theorem limitedTester_eq (base : Ietf.Primitives) (ψ : (Fin u → Pub p) → State Z)
    (unit : ∀pks,‖ψ pks‖=1) (A : Controller p Z u) (cap q qD : ℕ)
    (calls : ∀view,Within slotWeight (A view) q)
    (decaps : ∀view,Within Figure5UserBudget.countDecaps (A view) qD) :
    limitedTester base ψ unit A cap (queryBudget p q qD u cap)=randomTester base ψ unit A cap := by
  let B := queryBudget p q qD u cap
  have slot (i : Fin u × Fin cap) : limitedSlot base ψ unit A i B=chooseTester base ψ unit A (some i) := by
    funext T
    exact Figure5LimitedHash.contextTester_eq base _ _ B T
      (fun os => participant_budget base ψ unit A i.1 i.2 q qD calls decaps os T)
  unfold limitedTester randomTester
  split
  · exact congrArg (mixed _) (funext slot)
  · rfl

theorem fair_limited_tester (base : Ietf.Primitives) (ψ : (Fin u → Pub p) → State Z)
    (unit : ∀pks,‖ψ pks‖=1) (A : Controller p Z u) (cap q qD : ℕ)
    (calls : ∀view,Within slotWeight (A view) q)
    (decaps : ∀view,Within Figure5UserBudget.countDecaps (A view) qD)
    (admissible : successful base ψ A cap false=1) :
    let B := queryBudget p q qD u cap
    2*|fairWin base ψ A cap-1/2| ≤ (u:ℝ)*cap*Loose.Context.bound p B
      (testerAdv base (limitedTester base ψ unit A cap B)+2*blindLoss p (B.q+B.qF)) := by
  dsimp only
  rw [limitedTester_eq base ψ unit A cap q qD calls decaps]
  exact fair_random_tester base ψ unit A cap q qD calls decaps admissible

end
end Frodo.Security.QuantumMultiSecurity

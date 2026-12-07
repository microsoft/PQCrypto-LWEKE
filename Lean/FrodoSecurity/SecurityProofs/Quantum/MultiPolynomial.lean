import SecurityProofs.Quantum.MultiSecurity
import SecurityProofs.Quantum.SlotCompileBudget

/-! Explicit polynomial query losses for the adaptive multi-user reduction.
The original budget includes every public G₁, G₂, F and decapsulation request. -/
namespace Frodo.Security.QuantumMultiSecurity
open Frodo Figure5Profile Figure5QuantumCPA Figure5MeasuredCCA Figure5MixtureSecurity
open QuantumMultiSource QuantumMultiCoins QuantumPuncture Figure5Expansion QuantumMultiBudget
open QuantumSlotCompile USimulation
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
set_option linter.unusedSectionVars false
set_option maxHeartbeats 400000
set_option maxRecDepth 6500
variable {p : Profile} {u cap : ℕ} {Z : Type} [Fintype Z] [LinearOrder (Derive p)]

def queryBudget (p : Profile) (q qD users challenges : ℕ) : QROM.Budget where
  users := 1
  challenges := 1
  q := sumBudget q qD users challenges
  qF := sumBudget q qD users challenges
  qD := sumBudget q qD users challenges
  depth := sumBudget q qD users challenges
  saltBits := 8*p.saltBytes
  lambda := 8*p.secBytes
  gamma := 8*p.seedSEBytes
  messages := ⟨Fintype.card (Field p),Fintype.card_pos⟩
  delta := table4 p

theorem participant_budget (base : Ietf.Primitives) (ψ : (Fin u → Pub p) → State Z) (unit : ∀pks,‖ψ pks‖=1)
    (A : Controller p Z u) (j : Fin u) (s : Fin cap) (q qD : ℕ)
    (calls : ∀view,Within slotWeight (A view) q) (decaps : ∀view,Within Figure5UserBudget.countDecaps (A view) qD)
    (os : OtherCoins p j) (T : Table p) :
    boundedStrategy (participant base ψ unit A j s os T) (queryBudget p q qD u cap) := by
  intro pk
  let pr := primitives p base T
  have cost := localSlot_bound pr A cap j s (fun i h => key pr (os ⟨i,h⟩)) pk q qD calls decaps
  exact compile_fits (width base A j s) (witness base ψ unit) (slotCode pr A j s os pk) true _ cost

/-- One term for each user/challenge slot. The query bound for its explicit
tester is q+3·(u·c−1)+4·qD before the one-user loss is applied. -/
theorem multi_security_queries (base : Ietf.Primitives) (ψ : (Fin u → Pub p) → State Z) (unit : ∀pks,‖ψ pks‖=1)
    (A : Controller p Z u) (cap q qD : ℕ) (calls : ∀view,Within slotWeight (A view) q)
    (decaps : ∀view,Within Figure5UserBudget.countDecaps (A view) qD) :
    |multiGame base ψ A cap false-multiGame base ψ A cap true| ≤ ∑j : Fin u,∑s : Fin cap,
      Loose.Context.bound p (queryBudget p q qD u cap) (slotAdv base ψ unit A j s) :=
  multi_security_of_bounds base ψ unit A (fun _ _ => queryBudget p q qD u cap)
    (fun j s => participant_budget base ψ unit A j s q qD calls decaps) (fun _ _ => le_rfl) (fun _ _ => le_rfl)

end
end Frodo.Security.QuantumMultiSecurity

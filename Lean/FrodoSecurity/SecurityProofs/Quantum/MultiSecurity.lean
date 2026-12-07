import SecurityProofs.Quantum.MultiParticipants
import SecurityProofs.Quantum.MultiSlotContext
import SecurityProofs.Quantum.SlotCompileCorrect
import SecurityProofs.Quantum.Figure5.AdaptiveLooseContext

/-! Multi-user, multi-challenge adaptive quantum CCA security by a loose
user-by-challenge hybrid. Every summand uses an explicit ordinary seeded PKE
tester, with its own privately generated non-target receivers. -/
namespace Frodo.Security.QuantumMultiSecurity
open Frodo Figure5Profile Figure5QuantumCPA Figure5MeasuredCCA Figure5MixtureSecurity
open QuantumMultiSource QuantumMultiCoins QuantumPuncture SHAKEMatrix Figure5Expansion
open QuantumSlotCompile
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub Figure5QuantumCPA.inputFinite
set_option linter.unusedSectionVars false
set_option maxHeartbeats 400000
set_option maxRecDepth 6500
variable {p : Profile} {u cap : ℕ} {Z : Type} [Fintype Z]

theorem slot_source (base : Ietf.Primitives) (ψ : (Fin u → Pub p) → State Z) (unit : ∀pks,‖ψ pks‖=1)
    (A : Controller p Z u) (j : Fin u) (s : Fin cap) (b : Bool) :
    singleSlot base ψ A j s b = Loose.Context.source base (flat (OtherCoins p j)) (participant base ψ unit A j s) (!b) := by
  rw [slot_context]; unfold Loose.Context.source
  apply congrArg (mean (flat (OtherCoins p j)));funext os
  apply congrArg (mean (tableLaw p));funext T
  apply congrArg (mean (flat (Figure5MeasuredCCA.Coins p)));funext c
  apply congrArg (mean (flat (Figure5QuantumCPA.Raw p)));funext raw
  let pr := primitives p base T
  let r := restrictions p raw
  let k := setup pr c r.1 r.2.2
  exact (compile_correct pr k (!b) r.2.1 (width base A j s) (witness base ψ unit)
    (slotCode pr A j s os k.pk) true none (slotInput pr ψ j os k.pk)
    (fits_width base A j s os T k.pk) rfl).symm

variable [LinearOrder (Derive p)]

theorem slot_bound (base : Ietf.Primitives) (ψ : (Fin u → Pub p) → State Z) (unit : ∀pks,‖ψ pks‖=1)
    (A : Controller p Z u) (j : Fin u) (s : Fin cap) (B : QROM.Budget)
    (capB : ∀os T,boundedStrategy (participant base ψ unit A j s os T) B)
    (spread : B.gamma≤8*p.seedSEBytes) (delta : table4 p≤B.delta) :
    |singleSlot base ψ A j s false-singleSlot base ψ A j s true| ≤ Loose.Context.bound p B (slotAdv base ψ unit A j s) := by
  simp only [slot_source _ _ unit,Bool.not_false,Bool.not_true]
  have h := Loose.Context.source_security base (flat (OtherCoins p j)) (participant base ψ unit A j s) B capB spread delta
  rwa [Loose.Context.advantage_eq] at h

theorem multi_security_of_bounds (base : Ietf.Primitives) (ψ : (Fin u → Pub p) → State Z) (unit : ∀pks,‖ψ pks‖=1)
    (A : Controller p Z u) (B : Fin u → Fin cap → QROM.Budget)
    (budgets : ∀j s os T,boundedStrategy (participant base ψ unit A j s os T) (B j s))
    (spread : ∀ j s,(B j s).gamma≤8*p.seedSEBytes) (delta : ∀ j s,table4 p≤(B j s).delta) :
    |multiGame base ψ A cap false-multiGame base ψ A cap true| ≤ ∑j : Fin u,∑s : Fin cap,
      Loose.Context.bound p (B j s) (slotAdv base ψ unit A j s) := by
  apply (multi_to_slots base ψ A cap).trans
  exact Finset.sum_le_sum (fun j _ => Finset.sum_le_sum (fun s _ =>
    slot_bound base ψ unit A j s (B j s) (budgets j s) (spread j s) (delta j s)))

/-- The unconditional finite-game reduction. Budgets count the maximum actual
source query path of each compiled participant, including simulated users. -/
theorem multi_security (base : Ietf.Primitives) (ψ : (Fin u → Pub p) → State Z) (unit : ∀pks,‖ψ pks‖=1)
    (A : Controller p Z u) (cap : ℕ) :
    |multiGame base ψ A cap false-multiGame base ψ A cap true| ≤ ∑j : Fin u,∑s : Fin cap,
      Loose.Context.bound p (slotBudget base ψ unit A j s) (slotAdv base ψ unit A j s) :=
  multi_security_of_bounds base ψ unit A (slotBudget base ψ unit A)
    (fun j s => Loose.Context.contextBudget_cap (participant base ψ unit A j s)) (fun _ _ => le_rfl) (fun _ _ => le_rfl)

end
end Frodo.Security.QuantumMultiSecurity

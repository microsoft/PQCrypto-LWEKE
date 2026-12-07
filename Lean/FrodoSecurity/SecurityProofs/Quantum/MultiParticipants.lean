import SecurityProofs.Quantum.MultiCoins
import SecurityProofs.Quantum.SlotCompile
import SecurityProofs.Quantum.Figure5.AdaptiveLooseBudget
import SecurityProofs.Quantum.Figure5.AdaptiveLoosePrivateCoins

/-! The target plaintexts, state and two-stage PKE tester for each
user/challenge slot. All sizes are obtained from the finite source code. -/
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
variable {p : Profile} {u : ℕ} {Z : Type} [Fintype Z]

private def maxWidth {I : Type} [Fintype I] (f : I→ℕ) := Finset.univ.sup f

private theorem le_maxWidth {I : Type} [Fintype I] (f : I→ℕ) (i : I) : f i≤maxWidth f :=
  Finset.le_sup (Finset.mem_univ i)

private def coinWidth (base : Ietf.Primitives) (A : Controller p Z u) (j : Fin u) (s : Fin cap)
    (h : OtherCoins p j × Table p × Pub p) :=
  coinCap (slotCode (primitives p base h.2.1) A j s h.1 h.2.2)

def width (base : Ietf.Primitives) (A : Controller p Z u) (j : Fin u) (s : Fin cap) : ℕ :=
  maxWidth (coinWidth base A j s)

theorem fits_width (base : Ietf.Primitives) (A : Controller p Z u) (j : Fin u) (s : Fin cap)
    (os : OtherCoins p j) (T : Table p) (pk : Pub p) :
    coinCap (slotCode (primitives p base T) A j s os pk) ≤ width base A j s :=
  le_maxWidth (coinWidth base A j s) (os,T,pk)

def witness (base : Ietf.Primitives) (ψ : (Fin u → Pub p) → State Z) (unit : ∀pks,‖ψ pks‖=1) : Z := by
  apply Classical.choice
  by_contra empty
  letI : IsEmpty Z := ⟨fun z => empty ⟨z⟩⟩
  let pk : Pub p := Classical.choose (seededKeys p base).support_nonempty
  have zero : ψ (fun _ => pk)=0 := by ext i;exact isEmptyElim i
  simpa [zero] using unit (fun _ => pk)

def participant (base : Ietf.Primitives) (ψ : (Fin u → Pub p) → State Z) (unit : ∀pks,‖ψ pks‖=1)
    (A : Controller p Z u) (j : Fin u) (s : Fin cap) :
    Loose.Context.StrategyFamily p (OtherCoins p j) (Space p Z (width base A j s)) :=
  fun os T => let pr := primitives p base T
    QuantumSlotCompile.strategy (width base A j s) (witness base ψ unit) (slotInput pr ψ j os)
      (fun _ => unit _) (slotCode pr A j s os)

variable [LinearOrder (Derive p)]

/-- An ordinary fair-bit, single-ciphertext seeded PKE game. The participant
samples all non-target user key seeds privately in its second stage. -/
def slotAdv (base : Ietf.Primitives) (ψ : (Fin u → Pub p) → State Z) (unit : ∀pks,‖ψ pks‖=1)
    (A : Controller p Z u) (j : Fin u) (s : Fin cap) : ℝ :=
  2*|Hybrid.win (Loose.Context.privateGame base (flat (OtherCoins p j)) (participant base ψ unit A j s))-1/2|

def slotBudget (base : Ietf.Primitives) (ψ : (Fin u → Pub p) → State Z) (unit : ∀pks,‖ψ pks‖=1)
    (A : Controller p Z u) (j : Fin u) (s : Fin cap) :=
  Loose.Context.contextBudget p (participant base ψ unit A j s)

end
end Frodo.Security.QuantumMultiSecurity

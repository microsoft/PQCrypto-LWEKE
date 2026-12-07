import SecurityProofs.Quantum.MultiCoins
import SecurityProofs.Quantum.SlotAveraging

/-! One authentic challenge slot as a table-indexed one-user external
program. The independent context consists exactly of the other key seeds.
The private target key occurs only in the honest target oracle. -/
namespace Frodo.Security.QuantumMultiCoins
open Frodo Figure5Profile Figure5QuantumCPA Figure5MeasuredCCA Figure5MixtureSecurity
open QuantumMultiSource QuantumPuncture SHAKEMatrix Figure5Expansion
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub Figure5QuantumCPA.inputFinite
set_option linter.unusedSectionVars false
set_option maxHeartbeats 350000
set_option maxRecDepth 6500
variable {p : Profile} {u : ℕ} {Z : Type} [Fintype Z]

def frozenExternal (base : Ietf.Primitives) (ψ : (Fin u → Pub p) → State Z) (A : Controller p Z u)
    (j : Fin u) (s : Fin cap) (b : Bool) (os : OtherCoins p j) (T : Table p) : ℝ :=
  let pr := primitives p base T
  mean (flat (Figure5MeasuredCCA.Coins p)) fun c => mean (flat (Figure5QuantumCPA.Raw p)) fun raw =>
    let r := restrictions p raw
    let u := setup pr c r.1 r.2.2
    external pr u b r.2.1 (slotCode pr A j s os u.pk) none (slotInput pr ψ j os u.pk)

theorem slot_context (base : Ietf.Primitives) (ψ : (Fin u → Pub p) → State Z) (A : Controller p Z u)
    (j : Fin u) (s : Fin cap) (b : Bool) :
    singleSlot base ψ A j s b = mean (flat (OtherCoins p j)) (fun os => mean (tableLaw p)
      (frozenExternal base ψ A j s (!b) os)) := by
  rw [slot_evaluation]
  let f := fun (os : OtherCoins p j) (k : KeyCoins p) (T : Table p) (raw : Figure5QuantumCPA.Raw p) (v : QuantumMultiCoins.ChallengeCoins p) =>
    let pr := primitives p base T
    let r := restrictions p raw
    let u := withChallenge (initialSetup pr k r.1 r.2.2) v
    external pr u (!b) r.2.1 (slotCode pr A j s os u.pk) none (slotInput pr ψ j os u.pk)
  apply Eq.trans _ (reindex j f)
  apply congrArg (mean (flat (Fin u → KeyCoins p)));funext ks
  apply congrArg (mean (tableLaw p));funext T
  apply congrArg (mean (flat (Figure5QuantumCPA.Raw p)));funext raw
  apply congrArg (mean (flat (QuantumMultiCoins.ChallengeCoins p)));funext v
  simp only [f,slotInput,withChallenge,initialSetup,all_keys,keys,slotCode]

end
end Frodo.Security.QuantumMultiCoins

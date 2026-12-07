import SecurityProofs.Quantum.MultiPolynomial

/-! Collapse the loose multi-user hybrid to one chosen-message IND-CPA tester.
The index is fixed before key generation. The empty set of challenge slots
has a zero multiplier and uses a tester with a constant guess. -/
namespace Frodo.Security.QuantumMultiSecurity
open Frodo Figure5Profile Figure5QuantumCPA Figure5MeasuredCCA Figure5MixtureSecurity
open QuantumMultiSource QuantumMultiCoins QuantumPuncture SHAKEMatrix Figure5Expansion
open QuantumMultiBudget USimulation
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
set_option linter.unusedSectionVars false
set_option maxHeartbeats 350000
set_option maxRecDepth 6000
variable {p : Profile} {u cap : ℕ} {Z : Type} [Fintype Z] [LinearOrder (Derive p)]

abbrev Tester (p : Profile) := Table p → Figure5FreshPKE.Tester p (Pub p × Field p)

def testerGame (base : Ietf.Primitives) (D : Tester p) : PMF Bool :=
  (flat Bool).bind fun b => ((tableLaw p).bind (fun T => let pr := primitives p base T
    seededBranch pr (seededKeys p pr) (D T) b)).map (fun v => v==b)

def testerAdv (base : Ietf.Primitives) (D : Tester p) : ℝ := 2*|Hybrid.win (testerGame base D)-1/2|

def chooseTester (base : Ietf.Primitives) (ψ : (Fin u → Pub p) → State Z) (unit : ∀pks,‖ψ pks‖=1)
    (A : Controller p Z u) : Option (Fin u × Fin cap) → Tester p
  | none => fun _ => ⟨Figure5External.Shared.pick,fun _ _ => PMF.pure false⟩
  | some (j,s) => Loose.Context.privateTester base (flat (OtherCoins p j)) (participant base ψ unit A j s)

theorem bound_mono (p : Profile) (B : QROM.Budget) : Monotone (Loose.Context.bound p B) := by
  intro x y h
  unfold Loose.Context.bound
  dsimp only
  gcongr

/-- One fixed tester suffices, with the number of challenge slots as loss.
It is selected from the finite family by its public distributional advantage.
This is an existence statement and requires no search by the running tester. -/
theorem one_tester (base : Ietf.Primitives) (ψ : (Fin u → Pub p) → State Z) (unit : ∀pks,‖ψ pks‖=1)
    (A : Controller p Z u) (cap q qD : ℕ) (calls : ∀view,Within slotWeight (A view) q)
    (decaps : ∀view,Within Figure5UserBudget.countDecaps (A view) qD) :
    ∃ D : Tester p, |multiGame base ψ A cap false-multiGame base ψ A cap true| ≤
      (u:ℝ)*cap*Loose.Context.bound p (queryBudget p q qD u cap) (testerAdv base D) := by
  let D := chooseTester (cap:=cap) base ψ unit A
  let val := fun i : Option (Fin u × Fin cap) => testerAdv base (D i)
  obtain ⟨k,_,greatest⟩ := Finset.exists_max_image Finset.univ val Finset.univ_nonempty
  refine ⟨D k,(multi_security_queries base ψ unit A cap q qD calls decaps).trans ?_⟩
  let Y := Loose.Context.bound p (queryBudget p q qD u cap) (val k)
  have step (j : Fin u) (s : Fin cap) :
      Loose.Context.bound p (queryBudget p q qD u cap) (slotAdv base ψ unit A j s)≤Y :=
    bound_mono _ _ (greatest (some (j,s)) (Finset.mem_univ _))
  apply (Finset.sum_le_sum (fun j _ => Finset.sum_le_sum (fun s _ => step j s))).trans_eq
  simp only [Finset.sum_const,Finset.card_univ,Fintype.card_fin,nsmul_eq_mul]
  change (u:ℝ)*((cap:ℝ)*Y)=(u:ℝ)*cap*Y
  ring

end
end Frodo.Security.QuantumMultiSecurity

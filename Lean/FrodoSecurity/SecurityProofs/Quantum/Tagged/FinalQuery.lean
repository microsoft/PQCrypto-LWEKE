import SecurityProofs.Quantum.TransportUnitaryLayer

/-! Decapsulation with a fixed derivation table and decoder. Comparing two
final tables changes the reply only when the exact selected final address
is marked. This is a classical query instrument, not a public depth layer. -/
namespace Frodo.Security.QuantumTagged
open QROM QuantumPuncture
open QuantumParallel.Shared.Transport
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false

variable {I X K : Type} [Fintype I] [Fintype K]

/-- The request and its selected address are already classical. Only the
key goes to the application; no address or reject bit is returned. -/
def returnKey (k : K) : Instrument I K where
  branch v o := if o = k then v else 0
  sub u v o := by by_cases e : o = k <;> simp [e]
  bound v := by simp [apply_ite]

theorem returnKey_total (k : K) : (returnKey (I:=I) k).Total := by
  intro v; simp [returnKey,apply_ite]

private def cut (A : Finset X) (a : X) : Finset I :=
  if a ∈ A then Finset.univ else ∅

private def decapReference (A : Finset X) (a : X) (f : X → K) : Reference I Unit K where
  extract := Instrument.ofUnitary (LinearIsometryEquiv.refl ℂ (State I))
  marked _ := cut A a
  finish _ := returnKey (f a)

/-- A full cut when the actual final address is marked, otherwise exact
agreement of the two chosen-key maps on every state. -/
def finalQueryLocal (A : Finset X) (a : X) (f : X → K) (world : Bool → X → K)
    (agree : ∀ b, a ∉ A → world b a = f a) : Local I :=
  let ref := decapReference (I:=I) A a f
  let W := fun b (_ : Unit) => returnKey (I:=I) (world b a)
  ref.toDecap (fun b => ref.extract.comp (W b))
    (fun b => Instrument.comp_total _ _ (Instrument.ofUnitary_total _) (fun _ => returnKey_total _))
    (ref.compatible_of_agree W (by
      intro b i v o
      by_cases touched : a ∈ A
      · have zero : keep (ref.marked i) v = 0 := by
          ext j; simp [ref,decapReference,cut,touched,keep]
        change keep (cut A a) v = 0 at zero
        simp [W,returnKey,ref,decapReference,zero]
      · have e := agree b touched
        simp only [W,returnKey,ref,decapReference,e]))

@[simp] theorem finalQueryLocal_kind (A : Finset X) (a : X) (f : X → K) (world : Bool → X → K)
    (agree : ∀ b, a ∉ A → world b a = f a) :
    (finalQueryLocal (I:=I) A a f world agree).kind = .decapQuery := rfl

theorem finalQueryLocal_world (A : Finset X) (a : X) (f : X → K) (world : Bool → X → K)
    (agree : ∀ b, a ∉ A → world b a = f a) (v : State I) (b : Bool) (k : Unit × K) :
    (finalQueryLocal A a f world agree).world b v k = if k.2 = world b a then v else 0 := rfl

theorem finalQueryLocal_ordinary (A : Finset X) (a : X) (f : X → K) (world : Bool → X → K)
    (agree : ∀ b, a ∉ A → world b a = f a) (v : State I) (k : Unit × K) :
    (finalQueryLocal A a f world agree).ordinary v k = if k.2 = f a then v else 0 := rfl

theorem finalQueryLocal_mass (A : Finset X) (a : X) (f : X → K) (world : Bool → X → K)
    (agree : ∀ b, a ∉ A → world b a = f a) (v : State I) :
    (finalQueryLocal A a f world agree).mass v = if a ∈ A then ‖v‖^2 else 0 := by
  change (∑ _ : Unit, acceptMass (cut A a) v) = _
  rw [Fintype.sum_unique]
  by_cases h : a ∈ A
  · simp only [cut,ite_eq_left h,acceptMass,PiLp.norm_sq_eq_of_L2]
  · simp [cut,h,acceptMass]

end
end Frodo.Security.QuantumTagged

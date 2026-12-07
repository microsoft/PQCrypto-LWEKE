import SecurityProofs.Quantum.JointMeasuredTransportFactor

/-! A deterministic public layer as one charged transport node. The
constructor uses only the two shared finite unitaries, the union projector,
and local pointwise agreement on the kept subspace. -/
namespace Frodo.Security.QuantumParallel.Shared.Transport
open QuantumPuncture
noncomputable section
variable {I : Type} [Fintype I]

def unitaryReference (prepare reference : Unitary I) (mark : Finset I) : Reference I Unit Unit :=
  ⟨Instrument.ofUnitary prepare,fun _ => mark,fun _ => Instrument.ofUnitary reference⟩

def publicUnitary (prepare reference : Unitary I) (world : Bool → Unitary I) (mark : Finset I)
    (agree : ∀ b v, world b (keep mark v) = reference (keep mark v)) : Local I :=
  let R := unitaryReference prepare reference mark
  let W := fun b (_ : Unit) => Instrument.ofUnitary (world b)
  R.toLocal .publicQuery (fun b => R.extract.comp (W b))
    (fun b => Instrument.comp_total _ _ (Instrument.ofUnitary_total _) (fun _ => Instrument.ofUnitary_total _))
    (R.compatible_of_agree W (fun b _ v _ => agree b v)) (by intro e; cases e)

@[simp] theorem publicUnitary_world (prepare reference : Unitary I) (world : Bool → Unitary I) (mark : Finset I)
    (agree : ∀ b v, world b (keep mark v) = reference (keep mark v)) (b : Bool) (v : State I) (o : Unit × Unit) :
    (publicUnitary prepare reference world mark agree).world b v o = world b (prepare v) := rfl

@[simp] theorem publicUnitary_ordinary (prepare reference : Unitary I) (world : Bool → Unitary I) (mark : Finset I)
    (agree : ∀ b v, world b (keep mark v) = reference (keep mark v)) (v : State I) (o : Unit × Unit) :
    (publicUnitary prepare reference world mark agree).ordinary v o = reference (prepare v) := rfl

@[simp] theorem publicUnitary_mass (prepare reference : Unitary I) (world : Bool → Unitary I) (mark : Finset I)
    (agree : ∀ b v, world b (keep mark v) = reference (keep mark v)) (v : State I) :
    (publicUnitary prepare reference world mark agree).mass v = QROM.acceptMass mark (prepare v) := by
  simp only [publicUnitary,Reference.toLocal,Reference.mass,unitaryReference,Instrument.ofUnitary,Fintype.sum_unique]

end
end Frodo.Security.QuantumParallel.Shared.Transport

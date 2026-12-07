import SecurityProofs.Quantum.Figure5.MeasuredCCA

namespace Frodo.Security.Figure5MeasuredCCA
open Frodo Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumDecapInstrument.Sequence
open Frodo.KEM (Profile)
noncomputable section
variable {p : Profile} {Z : Type} [Fintype Z]

/-- The challenger retains the classical G₂ answer on its private register. -/
def tag (y : Pair p) (v : Ket (Derive p) (Pair p) Z) : Ket (Derive p) (Pair p) (Work p Z) :=
  (WithLp.equiv 2 _).symm fun ⟨⟨t,z⟩,db⟩ => if t=some y then v (z,db) else 0

end
end Frodo.Security.Figure5MeasuredCCA

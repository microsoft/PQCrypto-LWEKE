import SecurityProofs.Quantum.JointMeasuredTransportFactor

/-! Fintype enumeration is proof-relevant at the Lean term level, but all
Born norms, local scores and operations are unchanged by re-enumeration.
This lets the ordinary-basis projection and the ordered compressed table
share a single transport tree without recoding either instrument. -/
namespace Frodo.Security.QuantumParallel.Shared.Transport
open QuantumPuncture
noncomputable section

/-- Copy a local instrument to another enumeration of the same basis.
All operational fields, in particular its outcome type and world maps, are
retained definitionally. Only the finite-norm certificates are transported. -/
def Local.enumerate {I : Type} {i : Fintype I} (j : Fintype I) (a : @Local I i) : @Local I j where
  Out := @Local.Out I i a
  fintype := @Local.fintype I i a
  kind := @Local.kind I i a
  world := @Local.world I i a
  ordinary := @Local.ordinary I i a
  miss := @Local.miss I i a
  mass := @Local.mass I i a
  mass_nonneg := @Local.mass_nonneg I i a
  control_zero := @Local.control_zero I i a
  world_norm := by cases Subsingleton.elim i j; exact a.world_norm
  miss_le := by cases Subsingleton.elim i j; exact a.miss_le
  gap := by cases Subsingleton.elim i j; exact a.gap
  telescope := by cases Subsingleton.elim i j; exact a.telescope

end
end Frodo.Security.QuantumParallel.Shared.Transport

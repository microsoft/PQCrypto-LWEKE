import SecurityProofs.Quantum.JointAddressClockTransport
import SecurityProofs.Quantum.TransportEnumeration

namespace Frodo.Security.QuantumParallel.Shared
open QuantumPuncture
noncomputable section

/-- Re-enumerate a control's input/output basis without changing its outcome
labels, branches or weights. -/
def Control.enumerate {I : Type} {i : Fintype I} (j : Fintype I) (a : @Control I i) : @Control I j where
  Outcome := @Control.Outcome I i a
  finite := @Control.finite I i a
  branch := @Control.branch I i a
  sub := @Control.sub I i a
  total := by cases Subsingleton.elim i j; exact a.total

/-- Re-enumerate the underlying shared basis, keeping the physical clock and
both private and public instruments unchanged. -/
def AddressClock.Stage.enumerate {I A : Type} {i : Fintype I} (j : Fintype I)
    (a : @AddressClock.Stage I A i) : @AddressClock.Stage I A j where
  prep := (@AddressClock.Stage.prep I A i a).enumerate j
  Out := @AddressClock.Stage.Out I A i a
  finiteOut := @AddressClock.Stage.finiteOut I A i a
  ordinary := @AddressClock.Stage.ordinary I A i a
  ordinary_total := by cases Subsingleton.elim i j; exact a.ordinary_total
  slots := @AddressClock.Stage.slots I A i a
  label := @AddressClock.Stage.label I A i a

end
end Frodo.Security.QuantumParallel.Shared

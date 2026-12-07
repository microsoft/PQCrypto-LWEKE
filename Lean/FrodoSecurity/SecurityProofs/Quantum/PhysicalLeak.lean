import SecurityProofs.Quantum.PhysicalRead

/-! The squared norms of the ordinary missing-symbol coordinates, summed
over all addresses. The other cells may remain in the compressed basis. -/
namespace Frodo.Security.QuantumExtract.PhysicalLeak
open QuantumPuncture QuantumDecapInstrument
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
variable {X Y Z : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z]

def missing (v : Amplitudes X Y Z) (z : Z) (b : Block X Y) : ℂ :=
  decompress Y (Spectral.slice v b.1 b.2 z) none

def leak (v : Amplitudes X Y Z) := Real.sqrt (∑ z, ∑ b, ‖missing v z b‖^2)

def recorded (S : Z → X → Finset Y) (v : Amplitudes X Y Z) : Amplitudes X Y (Z × Option X) :=
  fun db z => recordBranch S v z.2 db z.1

theorem leak_sq (v : Amplitudes X Y Z) : leak v^2 = ∑ z, ∑ b, ‖missing v z b‖^2 :=
  Real.sq_sqrt (by positivity)

theorem branches (S : Z → X → Finset Y) (v : Amplitudes X Y Z) :
    (∑ t, leak (recordBranch S v t)^2) = leak (recorded S v)^2 := by
  simp only [leak_sq,Fintype.sum_prod_type]
  exact Finset.sum_comm

end
end Frodo.Security.QuantumExtract.PhysicalLeak

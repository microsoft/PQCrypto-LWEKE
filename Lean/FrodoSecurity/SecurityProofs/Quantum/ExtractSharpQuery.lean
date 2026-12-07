import SecurityProofs.Quantum.ExtractSharpCell
import SecurityProofs.Quantum.ExtractDatabase

/-! Lift the orthogonal cell estimate to a superposed addressed query.
The independent answer/output permutations cost at most two per cell
basis change, and a compressed query uses two changes. -/
namespace Frodo.Security.QuantumExtract
open QuantumPuncture
open private compressed_record_of_cell_bound from SecurityProofs.Quantum.ExtractQuery
open private query_extraction_of_record_bound from SecurityProofs.Quantum.ExtractDatabase
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
variable {X Y Z A E W : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y]
  [Fintype Z] [Fintype A] [Fintype E] [Fintype W]

abbrev sharpScale (ε : ℝ) := 4*Real.sqrt 2*Real.sqrt ε

/-- One compressed query approximately commutes with one independent
coherent extraction write. The bound is uniform over the input state. -/
private theorem sharp_record (S : Finset Y) (answer : Option Y → Equiv.Perm Z) (a b : Equiv.Perm Z)
    (comm : ∀ o z, (answer o).symm ((if inFiber S o then a else b).symm z) =
      (if inFiber S o then a else b).symm ((answer o).symm z)) (v : Joint Y Z) :
    ‖compressed answer (record S a b v)-record S a b (compressed answer v)‖ ≤
      (4*Real.sqrt 2*Real.sqrt ((S.card:ℝ)/Fintype.card Y))*‖v‖ := by
  simpa only [← mul_assoc] using
    compressed_record_of_cell_bound S answer a b comm v _ (by positivity) (sharp_cell_commutator S)

theorem sharp_query_extraction (S : X → Finset Y) (ε : ℝ) (cap : ∀ x, (S x).card/(Fintype.card Y:ℝ) ≤ ε)
    (answer : Y → Equiv.Perm A) (out : Option X → Equiv.Perm E) (v : World X Y A E W) :
    ‖readRO answer (readExt S out v) - readExt S out (readRO answer v)‖ ≤
      (4*Real.sqrt 2 * Real.sqrt ε)*‖v‖ := by
  exact query_extraction_of_record_bound S ε cap answer out v _ (by positivity) sharp_record

end
end Frodo.Security.QuantumExtract

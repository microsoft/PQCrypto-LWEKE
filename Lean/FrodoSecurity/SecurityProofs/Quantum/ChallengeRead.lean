import SecurityProofs.Quantum.ChallengeInitial

/-! The honest classical G₂ read as a quantum measurement on the same
compressed database subsequently used by the adversary and the extractor. -/
namespace Frodo.Security.QuantumChallengeCell
open QuantumPuncture QuantumExtract Function
open scoped Classical
noncomputable section
variable {X Y Z : Type} [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z]
set_option maxRecDepth 5000
set_option maxHeartbeats 650000
set_option linter.unusedSectionVars false

def switchCell (x : X) : Unitary (Z × DB X Y) := act fun _ => cellGate x (decompress Y)

theorem switch_at (x : X) (u : Cell Y) (ψ : State Z) :
    switchCell x (atCell x u ψ) = atCell x (decompress Y u) ψ := by
  ext ⟨z,db⟩
  rw [switchCell,act_apply,cellGate_at]
  have off (o : Option Y) : offEmpty x (update db x o) ↔ offEmpty x db := by
    unfold offEmpty
    constructor <;> intro h i ne <;> simpa [update_of_ne ne] using h i ne
  simp only [WithLp.equiv_symm_apply,PiLp.toLp_apply,atCell,off,update_self]
  by_cases valid : offEmpty x db
  · simp only [if_pos valid]
    rw [matrix_action]
    simp only [Finset.sum_mul,mul_assoc]
  · simp [valid]

def selectOutcome (x : X) (y : Y) (v : State (Z × DB X Y)) : State (Z × DB X Y) :=
  (WithLp.equiv 2 _).symm fun ⟨z,db⟩ => if db x=some y then v (z,db) else 0

/-- Unnormalized ket for the reported outcome y. -/
def readBranch (x : X) (y : Y) (v : State (Z × DB X Y)) : State (Z × DB X Y) :=
  switchCell x (selectOutcome x y (switchCell x v))

def amplitude (Y : Type) [Fintype Y] : ℂ := ((Real.sqrt (Fintype.card Y:ℝ))⁻¹ : ℝ)

theorem read_empty (x : X) (y : Y) (ψ : State Z) :
    readBranch x y (emptyInit ψ) = amplitude Y • conditioned x y ψ := by
  rw [readBranch,empty_at x,switch_at,decompress_empty]
  have select : selectOutcome x y (atCell x (flat Y) ψ) = amplitude Y • atCell x (stored y) ψ := by
    ext ⟨z,db⟩
    by_cases off : offEmpty x db <;> by_cases same : db x=some y <;>
      simp [selectOutcome,atCell,flat,stored,PiLp.single_apply,off,same,amplitude]
  rw [select,map_smul,switch_at]; rfl

/-- Readout is uniform, even for quantum workspace prepared in an arbitrary
normalized state. The preceding equality also identifies the post-read ket. -/
theorem outcome_law (x : X) (y : Y) (ψ : State Z) (unit : ‖ψ‖=1) :
    ‖readBranch x y (emptyInit ψ)‖^2 = (SHAKEMatrix.flat Y y).toReal := by
  rw [read_empty,norm_smul,conditioned_unit x y ψ unit,mul_one]
  simp [amplitude,SHAKEMatrix.flat,PMF.uniformOfFintype_apply,ENNReal.toReal_inv,
    Complex.norm_real,Real.norm_eq_abs,sq_abs,inv_pow,Real.sq_sqrt]

end
end Frodo.Security.QuantumChallengeCell

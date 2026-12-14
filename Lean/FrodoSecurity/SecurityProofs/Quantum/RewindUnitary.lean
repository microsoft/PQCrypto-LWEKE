import SecurityProofs.Quantum.Figure5.MeasuredCompileQuery

/-! The measured compiler's compressed G query as a reversible public gate. -/
namespace Frodo.Security.QuantumPuncture.Rewind.Frame
open QuantumChallengeCell QuantumDecapInstrument.Sequence
open Figure5MeasuredCompiler (compressedRead compressedRead_sum)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxRecDepth 5000
set_option maxHeartbeats 85000

variable {X R H : Type} [Fintype X] [Fintype R] [Nonempty R] [Fintype H] [LinearOrder X]

private theorem read_norm (P : Port X R H) (v : State (H × DB X R)) :
    ‖compressedRead (X:=X) (Y:=R) (Z:=H) P v‖ = ‖v‖ := by
  unfold compressedRead Figure5MeasuredCompiler.changeDB QuantumDecapInstrument.MeasNoRecord.applyPort
  rw [QuantumDecapInstrument.Sparse.compressed_norm, LinearIsometryEquiv.norm_map,
      QuantumDecapInstrument.Sparse.compressed_norm]

attribute [local instance 2000] Classical.typeDecidableEq

private def readIsometry (P : Port X R H) :
    State (H × DB X R) →ₗᵢ[ℂ] State (H × DB X R) where
  toFun := compressedRead P
  map_add' v w := by
    ext ⟨h,d⟩
    simp only [PiLp.add_apply, compressedRead_sum, mul_add, Finset.sum_add_distrib]
  map_smul' c v := by
    ext ⟨h,d⟩
    simp only [PiLp.smul_apply, compressedRead_sum, RingHom.id_apply, smul_eq_mul,
      Finset.mul_sum, mul_left_comm c]
  norm_map' v := by
    have h := read_norm (X:=X) (R:=R) (H:=H) P
    have e : (inferInstance : LinearOrder X).toDecidableEq = Classical.typeDecidableEq X :=
      Subsingleton.elim _ _
    rw [e] at h
    exact h v

/-- Isometry suffices for reversibility on this finite-dimensional state space. -/
def gRead (P : Port X R H) : Unitary (H × DB X R) :=
  (readIsometry P).toLinearIsometryEquiv rfl

@[simp] theorem gRead_apply (P : Port X R H) (v : State (H × DB X R)) :
    gRead P v = compressedRead P v := rfl

end
end Frodo.Security.QuantumPuncture.Rewind.Frame

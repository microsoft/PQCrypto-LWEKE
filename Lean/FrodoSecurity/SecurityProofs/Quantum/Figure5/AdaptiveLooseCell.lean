import SecurityProofs.Quantum.Figure5.MeasuredFrontierGap
import SecurityProofs.Quantum.SparsePreparation
import SecurityProofs.Quantum.Figure5.MeasuredPost

/-! An honest read of a previously used shared table, expressed in its
ordinary basis. This applies to every unnormalized measurement history. -/
namespace Frodo.Security.QuantumDecapInstrument.Sparse
open QuantumExtract QuantumPuncture QuantumChallengeCell Sequence
open scoped Classical
open private QuantumExtract.Spectral.select QuantumExtract.Spectral.erase_order
  QuantumExtract.Spectral.mask_rest from SecurityProofs.Quantum.ExtractSpectral
noncomputable section
private theorem switch_raw {A B W : Type} [Fintype A] [Fintype B] [Nonempty B] [Fintype W]
    (x : A) (v : State (W × QuantumChallengeCell.DB A B)) (db : QuantumChallengeCell.DB A B) (w : W) :
    switchCell x v (w,db) = ∑ o, matrixEntry (decompress B) (db x) o * v (w, Function.update db x o) := by
  rw [switchCell,act_apply,cellGate_at]; rfl

variable {X Y Z : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z]
set_option linter.unusedSectionVars false
set_option maxHeartbeats 400000

private theorem switch_amp (x : X) (v : Ket X Y Z) :
    Sequence.amplitude (switchCell x v) = switch x (Sequence.amplitude v) := by
  funext db z
  change switchCell x v (z,db) = _
  rw [switch_raw]
  simp only [WithLp.equiv_symm_apply,PiLp.toLp_apply,switch,Sequence.amplitude]
  have de : (fun a b : X => Classical.propDecidable (a=b)) =
      (fun a b : X => (inferInstance : LinearOrder X).toDecidableEq a b) := Subsingleton.elim _ _
  rw [de]

private theorem select_amp (x : X) (y : Y) (v : Ket X Y Z) :
    Sequence.amplitude (selectOutcome x y v) =
      QuantumExtract.Spectral.select x (fun o => decide (o=some y)) (Sequence.amplitude v) := by
  classical
  funext db z
  simp [selectOutcome,Sequence.amplitude,QuantumExtract.Spectral.select]

theorem honest_project (x : X) (y : Y) (v : Ket X Y Z) :
    asCompressed (X:=X) (Y:=Y) (Z:=Z) (readBranch x y (asCompressed (X:=X) (Y:=Y) (Z:=Z) v)) =
      selectOutcome x y v := by
  let w := asCompressed (X:=X) (Y:=Y) (Z:=Z) v
  let a := Sequence.amplitude w
  let xs := (Finset.univ : Finset X).toList
  have has : x ∈ xs := Finset.mem_toList.mpr (Finset.mem_univ x)
  have nd : xs.Nodup := Finset.nodup_toList _
  have amp (u : Ket X Y Z) : Sequence.amplitude (asCompressed (X:=X) (Y:=Y) (Z:=Z) u) = basisChange xs (Sequence.amplitude u) := rfl
  have id : basisChange xs a = Sequence.amplitude v := by
    rw [←amp,compressed_twice]
  have eq : Sequence.amplitude (asCompressed (X:=X) (Y:=Y) (Z:=Z) (readBranch x y w)) =
      Sequence.amplitude (selectOutcome x y v) := by
    rw [amp,readBranch,switch_amp,select_amp,switch_amp,select_amp,←id]
    change basisChange xs (switch x (QuantumExtract.Spectral.select x _ (switch x a))) =
      QuantumExtract.Spectral.select x _ (basisChange xs a)
    rw [QuantumExtract.Spectral.erase_order xs x has (switch x _),switch_twice,
      QuantumExtract.Spectral.erase_order xs x has a,QuantumExtract.Spectral.mask_rest _ _ (List.Nodup.not_mem_erase nd)]
  ext ⟨z,db⟩
  exact congrFun (congrFun eq db) z

end
end Frodo.Security.QuantumDecapInstrument.Sparse

import SecurityProofs.Quantum.SparseReencrypt
import SecurityProofs.Quantum.Figure5.MeasuredCompileQuery

/-! Coherent sparse G₂ lookup in the compiled measured-CCA reduction. -/
namespace Frodo.Security.QuantumSparseStorage
open QuantumExtract QuantumPuncture QuantumDecapInstrument Sequence Figure5MeasuredCompiler
open private Sequence.update Sequence.fixed Sequence.fixed_inv from SecurityProofs.Quantum.DecapCircuit
set_option linter.unusedSectionVars false
set_option maxRecDepth 7000
set_option maxHeartbeats 450000
noncomputable section
variable {X Y Z : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z]

abbrev SparseKet (X Y Z : Type) [LinearOrder X] [Fintype X] [Fintype Y] [Fintype Z] :=
  State (Z × Register X Y)

/-- Change the database register indexing for comparisons with the semantic model. -/
def asTable (v : SparseKet X Y Z) : Ket X Y Z :=
  (WithLp.equiv 2 _).symm fun ⟨z,d⟩ => v (z,encode d)

def switchPort (P : Port X Y Z) : Unitary (Z × Register X Y) :=
  QuantumChallengeCell.act fun z => sparseCell (P.address z) (QuantumExtract.decompress Y)

def exchange (P : Port X Y Z) : Equiv.Perm (Z × Register X Y) where
  toFun s := (Sequence.update P (decode s.2 (P.address s.1)) s.1,s.2)
  invFun s := ((Sequence.update P (decode s.2 (P.address s.1))).symm s.1,s.2)
  left_inv := by rintro ⟨z,r⟩; simp only [Sequence.fixed,Equiv.symm_apply_apply]
  right_inv := by rintro ⟨z,r⟩; simp only [Sequence.fixed_inv,Equiv.apply_symm_apply]

/-- Decompress the addressed sparse cell, write the visible answer, recompress. -/
def sparseRead (P : Port X Y Z) : Unitary (Z × Register X Y) :=
  ((switchPort P).trans (LinearIsometryEquiv.piLpCongrLeft 2 ℂ ℂ (exchange P))).trans (switchPort P)

private theorem switchPort_at (P : Port X Y Z) (v : SparseKet X Y Z) (z : Z) (r : Register X Y) :
    switchPort P v (z,r) = ∑ i, matrixEntry (QuantumExtract.decompress Y) (decode r (P.address z)) i *
      v (z,write r (P.address z) i) := by
  change sparseCell (P.address z) (decompress Y)
    ((WithLp.equiv 2 _).symm (fun s => v (z,s))) r = _
  exact sparseCell_at (P.address z) (decompress Y) ((WithLp.equiv 2 _).symm (fun s => v (z,s))) r 

private theorem write_over (r : Register X Y) (x : X) (a b : Option Y) :
    write (write r x a) x b = write r x b := by
  apply decode_injective; simp [Function.update_idem]

theorem sparseRead_at (P : Port X Y Z) (v : SparseKet X Y Z) (z : Z) (r : Register X Y) :
    sparseRead P v (z,r) = ∑ i, matrixEntry (QuantumExtract.decompress Y) (decode r (P.address z)) i *
    ∑ j, matrixEntry (QuantumExtract.decompress Y) i j *
      v ((Sequence.update P i).symm z,write r (P.address z) j) := by
  unfold sparseRead
  simp only [LinearIsometryEquiv.trans_apply,switchPort_at]
  apply Finset.sum_congr rfl; intro i _
  apply congrArg (_*·)
  change switchPort P v ((Sequence.update P (decode (write r (P.address z) i) (P.address z))).symm z,
    write r (P.address z) i) = _
  have self : decode (write r (P.address z) i) (P.address z) = i := by rw [decode_write,Function.update_self]
  rw [self,switchPort_at,Sequence.fixed_inv,self]
  apply Finset.sum_congr rfl; intro j _
  exact congrArg (fun s => matrixEntry (decompress Y) i j * v ((Sequence.update P i).symm z,s)) (write_over r (P.address z) i j)

/-- The G₂ read step in the actual compiled suffix agrees at every amplitude. -/
theorem sparseRead_refines (P : Port X Y Z) (v : SparseKet X Y Z) :
    asTable (sparseRead P v) = compressedRead P (asTable v) := by
  ext ⟨z,d⟩
  change sparseRead P v (z,encode d) = _
  rw [sparseRead_at,compressedRead_sum]
  simp only [decode_encode,asTable,WithLp.equiv_symm_apply,PiLp.toLp_apply]
  apply Finset.sum_congr rfl; intro i _
  apply congrArg (_*·)
  apply Finset.sum_congr rfl; intro j _
  apply congrArg (_*·)
  apply congrArg (fun r => v ((Sequence.update P i).symm z,r))
  apply decode_injective; rw [decode_write,decode_encode,decode_encode]

def supported (q : ℕ) (v : SparseKet X Y Z) := ∀ z r, q<r.val.length → v (z,r)=0

theorem undo_write (r : Register X Y) (x : X) (o : Option Y) :
    write (write r x o) x (decode r x) = r := by
  apply decode_injective; simp [Function.update_idem]

/-- One complete query grows support by at most one record, including in a
superposition of different queried addresses. -/
theorem sparseRead_supported (P : Port X Y Z) (v : SparseKet X Y Z) (q : ℕ) (h : supported q v) :
    supported (q+1) (sparseRead P v) := by
  intro z r big
  have bound (o : Option Y) : q < (write r (P.address z) o).val.length := by
    have back := split_workspace (write r (P.address z) o) (P.address z) (decode r (P.address z))
    rw [undo_write] at back
    omega
  rw [sparseRead_at]
  simp [h _ _ (bound _)]

/-- The corresponding ordinary-basis prefix call, related by the existing
basis change on input and output. -/
theorem sparseRead_prefix (P : Port X Y Z) (v : SparseKet X Y Z) :
    asTable (sparseRead P v) =
      changeDB (MeasNoRecord.applyPort P (changeDB (asTable v))) := sparseRead_refines P v

end
end Frodo.Security.QuantumSparseStorage

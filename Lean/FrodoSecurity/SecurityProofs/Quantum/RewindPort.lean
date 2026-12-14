import SecurityProofs.Quantum.RewindTree
import SecurityProofs.Quantum.RewindGame

/-! A serial oracle gate commutes with a branch selector retained by its
response. Only a G gate can increase the unissued compressed support. -/
namespace Frodo.Security.QuantumPuncture.Rewind.Online
open QuantumDecapInstrument.Sequence (Port)
open private QuantumDecapInstrument.Sequence.update from SecurityProofs.Quantum.DecapCircuit
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 250000
set_option maxRecDepth 3500
set_option pp.maxSteps 300
set_option synthInstance.maxSize 2000
variable {Z J PK M S R C K : Type} [Fintype Z] [Fintype J] [Fintype PK]
  [Fintype M] [Fintype S] [Fintype R] [Nonempty R]
  [Fintype C] [Fintype K] [LinearOrder (Frame.Address PK M S)]

attribute [local instance 2000] Classical.typeDecidableEq

theorem g_project (P : Port (Frame.Address PK M S) R Z) (p : Z → Option J) (j : Option J)
    (ret : ∀ y z, p (P.write y z) = p z) (v : State (Serial.Basis Z PK M S R)) :
    Frame.gRead P (project p j v) = project p j (Frame.gRead P v) := by
  ext ⟨z,d⟩
  have same (i : Option R) : p ((QuantumDecapInstrument.Sequence.update P i).symm z) = p z := by
    cases i with
    | none => rfl
    | some y => simpa [QuantumDecapInstrument.Sequence.update] using (ret y ((P.write y).symm z)).symm
  by_cases h : p z = j <;>
    simp [Frame.gRead_apply, Figure5MeasuredCompiler.compressedRead_sum, project, same, h]

theorem h_project (P : Port (Patch.Address PK M C S) K Z) (f : Serial.Table PK M C S K)
    (p : Z → Option J) (j : Option J) (ret : ∀ y z, p (P.write y z) = p z)
    (v : State (Serial.Basis Z PK M S R)) :
    Frame.hashRead P f (project p j v) = project p j (Frame.hashRead P f v) := by
  ext ⟨z,d⟩
  let y := f (P.address z)
  have same : p ((P.write y).symm z) = p z := by
    simpa using (ret y ((P.write y).symm z)).symm
  change project p j v ((P.write y).symm z, d) = project p j (Frame.hashRead P f v) (z, d)
  simp only [project, part_apply, same]
  rfl

theorem g_support (P : Port (Frame.Address PK M S) R Z)
    {D : Finset (Frame.Address PK M S)} {q : ℕ} {v : State (Serial.Basis Z PK M S R)}
    (sv : Sparse.supported D q v) :
    Sparse.supported D (q+1) (Frame.gRead P v) := by
  rw [Frame.gRead_apply]
  exact sv.query P

theorem h_support (P : Port (Patch.Address PK M C S) K Z) (f : Serial.Table PK M C S K)
    {D : Finset (Frame.Address PK M S)} {q : ℕ} {v : State (Serial.Basis Z PK M S R)}
    (sv : Sparse.supported D q v) :
    Sparse.supported D q (Frame.hashRead P f v) := by
  intro db z big
  exact sv db ((P.write (f (P.address z))).symm z) big

end
end Frodo.Security.QuantumPuncture.Rewind.Online

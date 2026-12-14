import SecurityProofs.Quantum.GHS5.CompressedDef
import SecurityProofs.Quantum.Figure5.AdaptiveLooseCell

/-! The GHS CPA tree in ordinary coordinates equals its compressed implementation.
The equivalence holds on each partial branch, before taking any averages. -/
namespace Frodo.Security.GHS5.CPA
open QuantumDecapInstrument QuantumPuncture QuantumDecapInstrument.Sequence
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 300000
set_option maxRecDepth 5000
set_option synthInstance.maxSize 2000

variable {PK M R C S K Z : Type} {u c : ℕ}
  [Fintype R] [Nonempty R] [Fintype M] [Nonempty M] [Fintype PK]
  [Fintype S] [Fintype Z] [LinearOrder (PK × M × S)]

open Figure5MeasuredCompiler (changeDB compute_change observe_change change_twice_ket)
open QuantumExtract (basisChange switch switch_twice basisChange_switch marginal)
open private QuantumExtract.Spectral.select QuantumExtract.Spectral.erase_order
  QuantumExtract.Spectral.mask_rest from SecurityProofs.Quantum.ExtractSpectral
open private Sparse.switch_amp from SecurityProofs.Quantum.Figure5.AdaptiveLooseCell
open private Sequence.empty_tensor from SecurityProofs.Quantum.DecapUniform

section
variable {X : Type} [Fintype X] [LinearOrder X]

private theorem cut_amp (x : X) (z y : R) (v : Ket X R Z) :
    amplitude (cut x (fun o => o.getD z) v y) =
      QuantumExtract.Spectral.select x (fun o => decide (o.getD z = y)) (amplitude v) := by
  funext d i
  simp [cut,amplitude,QuantumExtract.Spectral.select]

private theorem honest_change (x : X) (z y : R) (v : Ket X R Z) :
    changeDB (cut x (fun o => o.getD z) v y) = Rewind.Online.honest x z y (changeDB v) := by
  let xs := (Finset.univ : Finset X).toList
  have has : x ∈ xs := Finset.mem_toList.mpr (Finset.mem_univ x)
  have nd : xs.Nodup := Finset.nodup_toList _
  have amp (u : Ket X R Z) : amplitude (changeDB u) = basisChange xs (amplitude u) := rfl
  have eq : amplitude (changeDB (cut x (fun o => o.getD z) v y)) =
      amplitude (QuantumChallengeCell.switchCell x
        (cut x (fun o => o.getD z) (QuantumChallengeCell.switchCell x (changeDB v)) y)) := by
    rw [amp,cut_amp,Sparse.switch_amp,cut_amp,Sparse.switch_amp,amp,
      QuantumExtract.Spectral.erase_order xs x has (amplitude v),basisChange_switch,switch_twice,
      QuantumExtract.Spectral.mask_rest _ _ nd.not_mem_erase,
      QuantumExtract.Spectral.erase_order xs x has, basisChange_switch]
  ext ⟨i,d⟩
  exact congrFun (congrFun eq d) i

attribute [local instance 2000] Classical.typeDecidableEq in
private theorem extract_change (F : X → Finset R) (v : Ket X R Z) (a : Option X) :
    changeDB (extPart F v a) =
      Rewind.Online.part (fun zd => QuantumExtract.extraction F zd.2) a (changeDB v) := by
  ext ⟨i,d⟩
  change compress (extPart F v a) d i = _
  rw [ext_mask]
  simp only [recordBranch,Rewind.Online.part_apply]
  split <;> rfl

private theorem read_change (P : Port X R Z) (v : Ket X R Z) :
    changeDB (MeasNoRecord.applyPort P v) =
      Rewind.Frame.gRead P (changeDB v) := by
  rw [Rewind.Frame.gRead_apply,Figure5MeasuredCompiler.compressedRead,change_twice_ket]

private theorem done_change (E : Finset Z) (v : Ket X R Z) :
    QROM.acceptMass (E ×ˢ Finset.univ) v = QROM.acceptMass (E ×ˢ Finset.univ) (changeDB v) := by
  simp only [QROM.acceptMass,Finset.sum_product]
  exact Finset.sum_congr rfl fun i _ => (marginal Finset.univ.toList (amplitude v) i).symm
end

theorem run_change (enc : PK → M → R → C) (pk : Fin u → PK) (z : R) (salt : Slot u c → S)
    (w : Tape u c PK M C S K) (b : Bool) (t : CPA u c PK M R C S K Z)
    (v : Ket (PK × M × S) R Z) :
    run enc pk z salt w b t v = live enc pk z salt w b t (changeDB v) := by
  induction t generalizing v with
  | done E =>
    rw [run,live]
    refine (done_change E v).trans ?_
    unfold QROM.acceptMass
    congr 2
    ext x
    simp
  | gate U t ih => rw [run,live,ih,compute_change]
  | readG P t ih => rw [run,live,ih,← MeasNoRecord.applyPort,read_change]
  | readH P t ih => rw [run,live,ih,compute_change]; rfl
  | observe p t ih => simp only [run,live,ih,observe_change]
  | challenge j t ih => simp only [run,live,ih,honest_change]
  | extract i ct s t ih => simp only [run,live,ih,extract_change]
  | readKey x t ih => exact ih (w.1 x) v

theorem run_live (enc : PK → M → R → C) (pk : Fin u → PK) (z : R) (salt : Slot u c → S)
    (w : Tape u c PK M C S K) (b : Bool) (t : CPA u c PK M R C S K Z) (ψ : State Z) :
    run enc pk z salt w b t (uniformTable ψ) =
      live enc pk z salt w b t
        ((WithLp.equiv 2 _).symm fun zd => if zd.2 = (fun _ => none) then ψ zd.1 else 0) := by
  rw [run_change]
  apply congrArg (live enc pk z salt w b t)
  ext ⟨i,d⟩
  change compress (uniformTable ψ) d i = _
  rw [compress_uniform]
  exact Sequence.empty_tensor ψ d i

end
end Frodo.Security.GHS5.CPA

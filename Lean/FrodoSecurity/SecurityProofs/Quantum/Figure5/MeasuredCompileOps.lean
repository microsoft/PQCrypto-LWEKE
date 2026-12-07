import SecurityProofs.Quantum.Figure5.MeasuredCompileQuery
import SecurityProofs.Quantum.AdaptiveLoose

/-! A branching monitor for the measured public simulator. Private extraction
outcomes and public responses are distinct, so only the latter select the
adversary's continuation. -/
namespace Frodo.Security.Figure5MeasuredCompiler
open Frodo Figure5Profile Figure5QuantumCPA Figure5MeasuredCCA QuantumDecapInstrument
open QuantumPuncture QuantumChallengeCell Sequence QuantumAdaptiveLoose
open QuantumExtract (G2Answer)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 140000
set_option maxRecDepth 7500
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
set_option synthInstance.maxSize 3000
variable {p : Profile} {Z : Type} [Fintype Z] [LinearOrder (Derive p)]
abbrev Basis (p : Profile) (Z : Type) := Z × Figure5ExtractQuery.Database p
open private Sequence.atTable from SecurityProofs.Quantum.DecapCircuit
open private Figure5MeasuredCCA.bareAux from SecurityProofs.Quantum.Figure5.MeasuredPost


variable {X Y : Type} [Fintype X] [LinearOrder X] [Fintype Y] [Nonempty Y]

private def sizedNorm {I : Type} [Fintype I] (v : State I) := ‖v‖

private def frameApplied {D A W : Type} [Fintype D] [Fintype A] [Nonempty A] [Fintype W]
    (a : D) (y : A) (v : Ket D A W) : Ket D A W := frame a y v

theorem frame_norm_any {D A W : Type} [Fintype D] [Fintype A] [Nonempty A] [Fintype W]
    (a : D) (y : A) (v : Ket D A W) (fin : Fintype (W × QuantumDecapInstrument.DB D A)) :
    @sizedNorm _ fin (frameApplied a y v) = @sizedNorm _ fin v := by
  revert fin
  let f₀ : Fintype (W × QuantumDecapInstrument.DB D A) := inferInstance
  have h : @sizedNorm _ f₀ (frameApplied a y v)=@sizedNorm _ f₀ v := (frame a y).norm_map v
  intro fin
  rw [Subsingleton.elim fin f₀]
  exact h

private theorem work_sub (U : Unitary Z) (v w : Ket X Y Z) : compute U (v-w)=compute U v-compute U w := by
  ext ⟨z,d⟩
  exact congrArg (fun s : State Z => s z) (U.map_sub (Sequence.atTable (X:=X) (Y:=Y) v d) (Sequence.atTable (X:=X) (Y:=Y) w d))

def workMoveGen (U : Unitary Z) : Move (Z × QuantumDecapInstrument.DB X Y) := by
  refine ⟨fun v => compute (X:=X) (Y:=Y) (Z:=Z) U v, ?_, ?_⟩
  · intro v;dsimp only [State,Ket] at v ⊢;exact compute_norm (X:=X) (Y:=Y) (Z:=Z) U v
  · intro v w;dsimp only [State,Ket] at v w ⊢;exact work_sub (X:=X) (Y:=Y) (Z:=Z) U v w

def readMoveGen (P : Port X Y Z) : Move (Z × QuantumDecapInstrument.DB X Y) where
  act := compressedRead (X:=X) (Y:=Y) (Z:=Z) P
  norm v := by unfold compressedRead changeDB MeasNoRecord.applyPort;rw [Sparse.compressed_norm,LinearIsometryEquiv.norm_map,Sparse.compressed_norm]
  sub v w := by unfold compressedRead MeasNoRecord.applyPort;rw [change_sub_ket,map_sub,change_sub_ket]

def observeInstrGen (l : Z→Z) : Instrument (Z × QuantumDecapInstrument.DB X Y) Z := by
  refine ⟨?_, ?_, ?_⟩
  · intro v o
    dsimp only [State,Ket] at v ⊢
    exact Measured.visible (X:=X) (Y:=Y) (Z:=Z) l v o
  · intro v;dsimp only [State,Ket] at v ⊢;exact Measured.visible_total (X:=X) (Y:=Y) l v
  · intro v w o;dsimp only [State,Ket] at v w ⊢;exact Measured.visible_sub (X:=X) (Y:=Y) l v w o

variable {X Y : Type} [Fintype X] [LinearOrder X] [Fintype Y] [Nonempty Y]
private theorem visibleGen (v : Ket X Y Z) (z : Z) :
    ‖Measured.visible id v z‖^2=∑ d, ‖v (z,d)‖^2 := by
  simp only [PiLp.norm_sq_eq_of_L2,Fintype.sum_prod_type,Measured.visible,WithLp.equiv_symm_apply,PiLp.toLp_apply,id_eq]
  rw [Finset.sum_eq_single z]
  · simp
  · intro j _ neq; simp [neq]
  · simp

theorem terminalGen (E : Finset Z) (a : X) (y : Y) (v : Ket X Y Z) :
    QROM.acceptMass (E ×ˢ Finset.univ) (changeDB (frame a y v))=QROM.acceptMass (E ×ˢ Finset.univ) v := by
  unfold QROM.acceptMass
  simp only [Finset.sum_product]
  apply Finset.sum_congr rfl;intro z _
  rw [←visibleGen,←visibleGen,←observe_change,observe_frame]
  unfold changeDB
  rw [Sparse.compressed_norm]
  apply congrArg (·^2)
  exact frame_norm_any a y (Measured.visible (X:=X) (Y:=Y) id v z) inferInstance

def decapInstrGen (pr : Ietf.Primitives) (r : Request p X) :
    Instrument (Z × QuantumDecapInstrument.DB X (G2Answer p)) (Option X × Field p) where
  out v o := changeDB (X:=X) (Y:=G2Answer p) (Z:=Z) (Measured.branch .sim pr r (changeDB (X:=X) (Y:=G2Answer p) (Z:=Z) v) o.1 o.2)
  total v := by
    dsimp only [State,Ket] at v ⊢
    simp only [changeDB,Sparse.compressed_norm]
    exact (Measured.branch_total .sim pr r (changeDB (X:=X) (Y:=G2Answer p) (Z:=Z) v)).trans (congrArg (·^2) (Sparse.compressed_norm (X:=X) (Y:=G2Answer p) (Z:=Z) v))
  sub v w o := by dsimp only [State,Ket] at v w ⊢;simp only [change_sub_ket,Measured.branch_sub]

end
end Frodo.Security.Figure5MeasuredCompiler

import SecurityProofs.Quantum.Figure5.AdaptiveLooseCoupled
import SecurityProofs.Quantum.MeasuredPerturbation

namespace Frodo.Security.Figure5MeasuredCCA.Loose
open Frodo Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumDecapInstrument Sequence
open QuantumDecapInstrument.Measured QuantumChallengeCell Figure5MixtureSecurity QuantumMeasuredPerturbation
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance 2000] Figure5MeasuredCCA.deriveEq
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
set_option linter.unusedSectionVars false
set_option maxHeartbeats 260000
set_option maxRecDepth 6500
variable {p : Profile} {Z : Type} [Fintype Z] [LinearOrder (Derive p)]

theorem D_stable (pr : Ietf.Primitives) (E : Finset Z) : Stable (D (p:=p) E) := by
  intro v w
  exact Measured.run_diff .sim pr (.done (E ×ˢ Finset.univ)) v w

private def sizeNorm {I : Type} [Fintype I] (v : State I) := ‖v‖

private def framed {X Y W : Type} [Fintype X] [Fintype Y] [Nonempty Y] [Fintype W]
    (a : X) (y : Y) (v : Ket X Y W) : Ket X Y W := frame a y v

private theorem frame_norm_std {X Y W : Type} [Fintype X] [Fintype Y] [Nonempty Y] [Fintype W]
    (a : X) (y : Y) (v : Ket X Y W) (fin : Fintype (W × QuantumDecapInstrument.DB X Y)) :
    @sizeNorm _ fin (framed a y v)=@sizeNorm _ fin v := by
  revert fin
  let f₀ : Fintype (W × QuantumDecapInstrument.DB X Y) := inferInstance
  have h : @sizeNorm _ f₀ (framed a y v)=@sizeNorm _ f₀ v := (frame a y).norm_map v
  intro fin; rw [Subsingleton.elim fin f₀]; exact h

private theorem frame_sub_std {X Y W : Type} [Fintype X] [Fintype Y] [Nonempty Y] [Fintype W]
    (a : X) (y : Y) (v w : Ket X Y W) : frame a y v-frame a y w=frame a y (v-w) :=
  ((frame a y).map_sub v w).symm

private theorem via_frame {X W : Type} [LinearOrder X] [Fintype X] [Fintype W]
    (pr : Ietf.Primitives) (t : Measured.Tree p X W) (a : X) (y : QuantumExtract.G2Answer p) :
    Stable (fun v => fromCompressed .sim pr t (frame a y (Sparse.asCompressed (X:=X) (Y:=QuantumExtract.G2Answer p) (Z:=W) v))) := by
  intro v w
  let comp := Sparse.asCompressed (X:=X) (Y:=QuantumExtract.G2Answer p) (Z:=W)
  have sv : comp v-comp w=comp (v-w) := by
    ext ⟨j,db⟩
    exact (congrFun (congrFun (compress_sub v w) db) j).symm
  have fn (x : Ket X (QuantumExtract.G2Answer p) W) : ‖frame a y x‖=‖x‖ :=
    frame_norm_std a y x inferInstance
  exact (fromCompressed_diff .sim pr t (frame a y (comp v)) (frame a y (comp w))).trans_eq (by
    rw [frame_sub_std,fn,fn,fn,sv];simp only [comp,Sparse.compressed_norm])

theorem post_stable (pr : Ietf.Primitives) (u : Setup p) (ch : Cipher p) (z m : Field p) (y : Pair p)
    (t : Continuation p Z) : Stable (post pr u ch z m y t) := by
  exact via_frame pr (bareLower u ch (t ch z)) (u.g u.pk,m,ch.2) y

end
end Frodo.Security.Figure5MeasuredCCA.Loose

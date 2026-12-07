import SecurityProofs.Quantum.Figure5.MeasuredCompileOps

namespace Frodo.Security.Figure5MeasuredCompiler
open Frodo Figure5Profile Figure5QuantumCPA Figure5MeasuredCCA QuantumDecapInstrument
open QuantumPuncture QuantumChallengeCell Sequence QuantumAdaptiveLoose
open QuantumExtract (G2Answer)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 100000
variable {p : Profile} {X Z : Type} [Fintype X] [LinearOrder X] [Fintype Z]
private theorem frame_sub_ket {D Y : Type} [Fintype D] [Fintype Y] [Nonempty Y]
    (a : D) (y : Y) (v w : Ket D Y Z) : frame (Z:=Z) a y (v-w)=frame (Z:=Z) a y v-frame (Z:=Z) a y w :=
  (frame (Z:=Z) a y).map_sub v w

theorem shiftedStableGen (pr : Ietf.Primitives) (t : Measured.Tree p X Z) (a : X) (y : G2Answer p)
    (v w : Ket X (G2Answer p) Z) :
    |Measured.fromCompressed .sim pr t (frame (Z:=Z) a y v)-
      Measured.fromCompressed .sim pr t (frame (Z:=Z) a y w)| ≤ (‖v‖+‖w‖)*‖v-w‖ := by
  dsimp only [Ket,State] at v w
  apply (Measured.fromCompressed_diff .sim pr t (frame (Z:=Z) a y v) (frame (Z:=Z) a y w)).trans_eq
  rw [←frame_sub_ket (Z:=Z)]
  exact congrArg₂ (·*·) (congrArg₂ (·+·) (frame_norm_any (W:=Z) a y v inferInstance)
    (frame_norm_any (W:=Z) a y w inferInstance)) (frame_norm_any (W:=Z) a y (v-w) inferInstance)
end
end Frodo.Security.Figure5MeasuredCompiler

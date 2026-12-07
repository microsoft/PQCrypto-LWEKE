import SecurityProofs.Quantum.AlignedDatabase
import SecurityProofs.Quantum.Figure5.MeasuredCompileOps

/-! Terminal acceptance is independent of the planted database frame.
The event reads only the visible register; its proof avoids conditioning
on, or even enumerating, a measured database value. -/
namespace Frodo.Security.QuantumDecapInstrument.Aligned
open QuantumPuncture QuantumExtract Sequence
open Figure5MeasuredCompiler (observe_change observe_frame)
open scoped Classical
noncomputable section
set_option maxRecDepth 7000
set_option linter.unusedSectionVars false
set_option maxHeartbeats 250000
variable {X Y Z : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z]
local instance (priority := 2000) enumDB (D A : Type) [LinearOrder D] [Fintype D] [Fintype A] : Fintype (D → Option A) :=
  @Pi.instFintype D (fun _ => Option A) (fun a b => LinearOrder.toDecidableEq a b) inferInstance fun _ => inferInstance
local notation "V" => Ket X Y Z
local notation "C" => changeIso (X:=X) (Y:=Y) (Z:=Z)
local notation "Φ" => frameIso (X:=X) (Y:=Y) (Z:=Z)
open private Figure5MeasuredCompiler.visibleGen from SecurityProofs.Quantum.Figure5.MeasuredCompileOps

private theorem mass_visible (P : Z → Prop) (v : V) :
    QROM.acceptMass (visibleMark (X:=X) (Y:=Y) P) v = ∑ z ∈ Finset.univ.filter P, ‖Measured.visible id v z‖^2 := by
  have shape : visibleMark (X:=X) (Y:=Y) P = (Finset.univ.filter P) ×ˢ Finset.univ := by
    ext b; simp [visibleMark]
  rw [shape,QROM.acceptMass,Finset.sum_product]
  exact Finset.sum_congr rfl fun z _ => (Figure5MeasuredCompiler.visibleGen (X:=X) (Y:=Y) (Z:=Z) v z).symm

private theorem mass_change (P : Z → Prop) (v : V) :
    QROM.acceptMass (visibleMark (X:=X) (Y:=Y) P) (C v) = QROM.acceptMass (visibleMark (X:=X) (Y:=Y) P) v := by
  rw [mass_visible,mass_visible]
  apply Finset.sum_congr rfl; intro z _
  rw [changeIso_apply,←observe_change,←changeIso_apply,LinearIsometryEquiv.norm_map]

private theorem mass_frame (P : Z → Prop) (a : X) (y : Y) (v : V) :
    QROM.acceptMass (visibleMark (X:=X) (Y:=Y) P) (QuantumChallengeCell.frame (Z:=Z) a y v) =
      QROM.acceptMass (visibleMark (X:=X) (Y:=Y) P) v := by
  have shape : visibleMark (X:=X) (Y:=Y) P = (Finset.univ.filter P) ×ˢ Finset.univ := by
    ext b; simp [visibleMark]
  simp only [shape,QROM.acceptMass,Finset.sum_product,QuantumChallengeCell.frame_at]
  apply Finset.sum_congr rfl; intro z _
  let e : DB X Y ≃ DB X Y := QuantumChallengeCell.permutation a y
  change (∑ d : DB X Y, ‖v (z,e d)‖^2) = ∑ d : DB X Y, ‖v (z,d)‖^2
  exact Equiv.sum_comp e (fun d => ‖v (z,d)‖^2)

/-- Carry the same terminal visible event through all installed frames plus
the switch from the compressed basis to the ordinary basis. -/
theorem accept_carry (P : Z → Prop) (xs : List (X × Y)) (v : V) :
    QROM.acceptMass (visibleMark (X:=X) (Y:=Y) P) (C (Φ xs v)) =
      QROM.acceptMass (visibleMark (X:=X) (Y:=Y) P) v := by
  rw [mass_change,frameIso_apply]
  induction xs with
  | nil => rfl
  | cons e es ih => simp only [MultiFrame.frames_cons,mass_frame,ih]

end
end Frodo.Security.QuantumDecapInstrument.Aligned

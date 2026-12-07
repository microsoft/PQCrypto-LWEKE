import SecurityProofs.Quantum.MeasNoRecord

/-! The real, unrecorded Figure 5 instrument and its continuity as a binary
quantum test, including ensembles with different weights on the two sides. -/
namespace Frodo.Security.QuantumDecapInstrument.MeasNoRecord
open Frodo Figure5Profile QuantumExtract QuantumPuncture Sequence QROM
open Measured (Tree visible)
open Frodo.KEM (Profile)
open scoped Classical
open private QuantumHybrid.sum_norm_mul_norm_le from SecurityProofs.Quantum.HybridAverage
noncomputable section
variable {X Y Z : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z] {p : Profile}
set_option linter.unusedSectionVars false
set_option maxHeartbeats 800000
set_option maxRecDepth 6000

private theorem variation {I : Type} [Fintype I] [DecidableEq I] (e : Finset I) (u v : State I) :
    |acceptMass e u-acceptMass e v| + |acceptMass eᶜ u-acceptMass eᶜ v| ≤ ‖u-v‖*(‖u‖+‖v‖) := by
  let d := fun i => ‖u i‖^2-‖v i‖^2
  have each i : |d i| ≤ ‖(u-v) i‖*(‖u i‖+‖v i‖) := by
    rw [show d i = (‖u i‖-‖v i‖)*(‖u i‖+‖v i‖) by dsimp [d];ring,abs_mul,abs_of_nonneg (add_nonneg (norm_nonneg _) (norm_nonneg _))]
    exact mul_le_mul_of_nonneg_right (abs_norm_sub_norm_le _ _) (add_nonneg (norm_nonneg _) (norm_nonneg _))
  simp only [acceptMass,←Finset.sum_sub_distrib]
  apply (add_le_add (Finset.abs_sum_le_sum_abs d e) (Finset.abs_sum_le_sum_abs d eᶜ)).trans
  rw [Finset.sum_add_sum_compl]
  apply (Finset.sum_le_sum (fun i _ => each i)).trans
  simp only [mul_add,Finset.sum_add_distrib]
  exact add_le_add (QuantumHybrid.sum_norm_mul_norm_le _ _) (QuantumHybrid.sum_norm_mul_norm_le _ _)


private theorem ensemble_cs {B T : Type} [Fintype B] [SeminormedAddCommGroup T]
    (u v : B → T) : ∑ b, ‖u b‖*‖v b‖ ≤ Real.sqrt (∑ b, ‖u b‖^2)*Real.sqrt (∑ b, ‖v b‖^2) :=
  Real.sum_mul_le_sqrt_mul_sqrt _ _ _

private theorem branch_cs {B T : Type} [Fintype B] [SeminormedAddCommGroup T]
    (project : B → T → T) (h : ∀ w, ∑ b, ‖project b w‖^2=‖w‖^2) (u v : T) :
    ∑ b, ‖project b u‖*‖project b v‖ ≤ ‖u‖*‖v‖ := by
  simpa only [h,Real.sqrt_sq (norm_nonneg _)] using ensemble_cs (project · u) (project · v)

private theorem diffs {B : Type} [Fintype B] (f g : B → ℝ) :
    |(∑ i, f i) - ∑ i, g i| ≤ ∑ i, |f i-g i| := by
  rw [←Finset.sum_sub_distrib]; exact Finset.abs_sum_le_sum_abs _ _

theorem variation_tree (pr : Ietf.Primitives) (t : Tree p X Z) (u v : Ket X (G2Answer p) Z) :
    |run pr true t u-run pr true t v| + |run pr false t u-run pr false t v| ≤ ‖u-v‖*(‖u‖+‖v‖) := by
  induction t generalizing u v with
  | done e =>
    simp only [run,if_true,Bool.false_eq_true,if_false]
    unfold Sequence.Ket QuantumPuncture.State at u v
    simpa only [acceptMass] using (@variation (Z × DB X (G2Answer p)) inferInstance inferInstance e u v)
  | gate U t ih => simpa only [run,compute_norm,compute_dist] using ih (compute U u) (compute U v)
  | read P t ih => simpa only [run,←map_sub,LinearIsometryEquiv.norm_map] using ih (Sequence.query P u) (Sequence.query P v)
  | observe l t ih =>
    simp only [run]
    apply (add_le_add (diffs ..) (diffs ..)).trans
    rw [←Finset.sum_add_distrib]
    apply (Finset.sum_le_sum (fun b _ => ih b (visible l u b) (visible l v b))).trans
    simp only [←Measured.visible_sub,mul_add,Finset.sum_add_distrib]
    exact add_le_add (branch_cs (fun b (w : Ket X (G2Answer p) Z) => visible l w b) (fun w => Measured.visible_total l w) (u-v) u)
      (branch_cs (fun b (w : Ket X (G2Answer p) Z) => visible l w b) (fun w => Measured.visible_total l w) (u-v) v)
  | decap r t ih =>
    simp only [run]
    apply (add_le_add (diffs ..) (diffs ..)).trans
    rw [←Finset.sum_add_distrib]
    apply (Finset.sum_le_sum (fun k _ => ih k (reply pr r k u) (reply pr r k v))).trans
    simp only [←reply_sub,mul_add,Finset.sum_add_distrib]
    exact add_le_add (branch_cs (T:=Ket X (G2Answer p) Z) (B:=Field p) (reply pr r) (fun w => reply_total pr r w) (u-v) u)
      (branch_cs (T:=Ket X (G2Answer p) Z) (B:=Field p) (reply pr r) (fun w => reply_total pr r w) (u-v) v)

/-- Families on the two sides may assign different probabilities to a private
outcome. Only total energy needs to agree. -/
theorem ensemble {B : Type} [Fintype B] (pr : Ietf.Primitives) (t : B → Tree p X Z)
    (u v : B → Ket X (G2Answer p) Z) (n : ℝ) (hn : 0 ≤ n)
    (hu : ∑ b, ‖u b‖^2=n^2) (hv : ∑ b, ‖v b‖^2=n^2) :
    |(∑ b, run pr true (t b) (u b)) - ∑ b, run pr true (t b) (v b)| ≤
      Real.sqrt (∑ b, ‖u b-v b‖^2)*n := by
  have sums (w : B → Ket X (G2Answer p) Z) :
      (∑ b, run pr true (t b) (w b))+(∑ b, run pr false (t b) (w b))=∑ b, ‖w b‖^2 := by
    simp only [←Finset.sum_add_distrib,conserve]
  have neg : (∑ b, run pr false (t b) (u b))-(∑ b, run pr false (t b) (v b)) =
      -((∑ b, run pr true (t b) (u b))-(∑ b, run pr true (t b) (v b))) := by linarith [sums u,sums v]
  have h := add_le_add (diffs (fun b => run pr true (t b) (u b)) (fun b => run pr true (t b) (v b)))
    (diffs (fun b => run pr false (t b) (u b)) (fun b => run pr false (t b) (v b)))
  rw [neg,abs_neg,←Finset.sum_add_distrib] at h
  have h' := h.trans (Finset.sum_le_sum fun b _ => variation_tree pr (t b) (u b) (v b))
  simp only [mul_add,Finset.sum_add_distrib] at h'
  have a := ensemble_cs (fun b => u b-v b) u
  have b := ensemble_cs (fun b => u b-v b) v
  rw [hu,Real.sqrt_sq hn] at a; rw [hv,Real.sqrt_sq hn] at b
  linarith

end
end Frodo.Security.QuantumDecapInstrument.MeasNoRecord

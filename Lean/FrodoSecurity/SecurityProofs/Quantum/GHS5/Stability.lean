import SecurityProofs.Quantum.GHS5.Tree

/-! Probability and norm estimates for the adaptive continuations. -/
namespace Frodo.Security.GHS5
open QuantumDecapInstrument QuantumExtract QuantumPuncture QuantumDecapInstrument.Sequence
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 450000
set_option maxRecDepth 4000

variable {X Y Z : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z]

open private Measured.transfer Measured.terminal from SecurityProofs.Quantum.ClassicalDecapCoupling
open Measured (visible visible_total visible_sub)
namespace Tree

structure Stable {E : Type} [NormedAddCommGroup E] (p : E → ℝ) : Prop where
  nonneg : ∀ v, 0 ≤ p v
  mass : ∀ v, p v ≤ ‖v‖^2
  change : ∀ u v, |p u - p v| ≤ (‖u‖+‖v‖)*‖u-v‖

variable {E I : Type} [NormedAddCommGroup E] [Fintype I]

private theorem split_stable (w : E → I → E)
    (total : ∀ v, ∑ i, ‖w v i‖^2 = ‖v‖^2)
    (sub : ∀ u v i, w (u-v) i = w u i - w v i)
    (p : I → E → ℝ) (h : ∀ i, Stable (p i)) :
    Stable (fun v => ∑ i, p i (w v i)) where
  nonneg v := Finset.sum_nonneg fun i _ => (h i).nonneg _
  mass v := (Finset.sum_le_sum fun i _ => (h i).mass _).trans_eq (total v)
  change u v := by
    apply Measured.transfer (w u) (w v) _ _ _ _ _
      (norm_nonneg _) (norm_nonneg _) (norm_nonneg _) (total u) (total v) _
      (fun i => (h i).change _ _)
    simp only [←sub,total,le_refl]

private theorem iso_stable (w : E → E) (norm : ∀ v, ‖w v‖ = ‖v‖)
    (dist : ∀ u v, ‖w u - w v‖ = ‖u-v‖)
    {p : E → ℝ} (h : Stable p) : Stable (fun v => p (w v)) where
  nonneg _ := h.nonneg _
  mass v := by simpa only [norm] using h.mass (w v)
  change u v := by simpa only [norm,dist] using h.change (w u) (w v)

private theorem leaf {B : Type} [Fintype B] (V : Finset B) :
    Stable (QROM.acceptMass V) where
  nonneg _ := QROM.acceptMass_nonneg ..
  mass v := by
    rw [PiLp.norm_sq_eq_of_L2 (fun _ : B => ℂ)]
    exact Finset.sum_le_sum_of_subset_of_nonneg (Finset.subset_univ V) fun _ _ _ => sq_nonneg _
  change := Measured.terminal V

theorem stable (t : Tree X Y Z) : Stable t.recorded ∧ Stable t.sim := by
  induction t with
  | done V =>
    simp only [show recorded (.done V : Tree X Y Z) = QROM.acceptMass (V ×ˢ Finset.univ) by rfl,
      show sim (.done V : Tree X Y Z) = QROM.acceptMass (V ×ˢ Finset.univ) by rfl]
    exact ⟨leaf _, leaf _⟩
  | gate U t ih =>
    change Stable (fun v => recorded (.gate U t : Tree X Y Z) v) ∧ Stable (fun v => sim (.gate U t : Tree X Y Z) v)
    simp only [recorded,sim]
    exact ⟨iso_stable (E := Ket X Y Z) (compute U) (compute_norm U) (compute_dist U) ih.1,
      iso_stable (E := Ket X Y Z) (compute U) (compute_norm U) (compute_dist U) ih.2⟩
  | read P t ih =>
    change Stable (fun v => recorded (.read P t : Tree X Y Z) v) ∧ Stable (fun v => sim (.read P t : Tree X Y Z) v)
    simp only [recorded,sim]
    have dist (u v : Ket X Y Z) : ‖Sequence.query P u - Sequence.query P v‖ = ‖u-v‖ := by
      rw [←map_sub, LinearIsometryEquiv.norm_map]
    exact ⟨iso_stable (E := Ket X Y Z) (Sequence.query P) (LinearIsometryEquiv.norm_map (Sequence.query P)) dist ih.1,
      iso_stable (E := Ket X Y Z) (Sequence.query P) (LinearIsometryEquiv.norm_map (Sequence.query P)) dist ih.2⟩
  | observe l t ih =>
    change Stable (fun v => recorded (.observe l t : Tree X Y Z) v) ∧ Stable (fun v => sim (.observe l t : Tree X Y Z) v)
    simp only [recorded,sim]
    exact ⟨split_stable (E := Ket X Y Z) (visible l) (visible_total l) (visible_sub l)
        (fun i => (t i).recorded) (fun i => (ih i).1),
      split_stable (E := Ket X Y Z) (visible l) (visible_total l) (visible_sub l)
        (fun i => (t i).sim) (fun i => (ih i).2)⟩
  | draw x z t ih =>
    change Stable (fun v => recorded (.draw x z t : Tree X Y Z) v) ∧ Stable (fun v => sim (.draw x z t : Tree X Y Z) v)
    simp only [recorded,sim]
    let f := fun o : Option Y => o.getD z
    exact ⟨split_stable (E := Ket X Y Z) (cut x f) (cut_total x f) (cut_sub x f)
        (fun i => (t i).recorded) (fun i => (ih i).1),
      split_stable (E := Ket X Y Z) (cut x f) (cut_total x f) (cut_sub x f)
        (fun i => (t i).sim) (fun i => (ih i).2)⟩
  | decap r t ih =>
    change Stable (fun v => recorded (.decap r t : Tree X Y Z) v) ∧ Stable (fun v => sim (.decap r t : Tree X Y Z) v)
    simp only [recorded,sim]
    have h := split_stable (E := Ket X Y Z) (cut r.x r.pred) (cut_total r.x r.pred) (cut_sub r.x r.pred)
        (fun b => (t (r.answer b)).recorded) (fun b => (ih _).1)
    exact ⟨split_stable (E := Ket X Y Z) (extPart r.S) (ext_total r.S) (ext_sub r.S)
        (fun _ w => ∑ b, (t (r.answer b)).recorded (cut r.x r.pred w b)) (fun _ => h),
      split_stable (E := Ket X Y Z) (extPart r.S) (ext_total r.S) (ext_sub r.S)
        (fun i => (t i).sim) (fun i => (ih i).2)⟩

theorem ffp_nonneg (t : Tree X Y Z) (v : Ket X Y Z) : 0 ≤ ffp t v := by
  induction t generalizing v with
  | done => exact le_rfl
  | gate _ _ ih | read _ _ ih => exact ih _
  | observe _ _ ih | draw _ _ _ ih => exact Finset.sum_nonneg fun i _ => ih i _
  | decap r t ih =>
    rw [ffp]
    apply Finset.sum_nonneg
    rintro (_|i) _
    · exact ih none _
    · exact Finset.sum_nonneg fun b _ => ite_nonneg (ih (some i) _) (sq_nonneg _)

end Tree

end
end Frodo.Security.GHS5

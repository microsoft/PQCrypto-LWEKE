import SecurityProofs.Quantum.Figure5.ExtractTerminalCPA
import SecurityProofs.Quantum.Figure5.MeasuredTag
import SecurityProofs.Quantum.MeasuredReplySwap

/-! Once the challenge has been published, its retained private answer tag
is inert. A measured decapsulation sees the same shared database and the
final decision sees exactly the same returned key and public workspace. -/
namespace Frodo.Security.Figure5ExtractSchedule
open Frodo Figure5Profile Figure5QuantumCPA Figure5ExtractGates Figure5ExtractReply
open QROM QuantumExtract QuantumPuncture QuantumDecapInstrument Figure5MeasuredCCA
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
set_option maxHeartbeats 180000
set_option maxRecDepth 6500
set_option linter.unusedSectionVars false
variable {p : Profile} {Z : Type} [Fintype Z] [LinearOrder (Derive p)]

theorem terminal_secret_irrel (pr : Ietf.Primitives) (pk : Pub p) (sk sk' : Algebraic.Mat p.d p.n 8)
    (g : G₁ p) (F₀ : List Bool → Field p) (fb : Field p) (ch ct : Figure5ExtractGates.Cipher p) (legal : ct ≠ ch)
    (V : Field p → Finset Z) (v : Input p Z) :
    Measured.run .sim pr (terminal (wireRequest p pk sk (g pk) fb ct F₀) V) v =
      Measured.run .sim pr (terminal (wireRequest p pk sk' (g pk) fb ct F₀) V) v :=
  (terminal_block pr pk sk g F₀ fb ch ct legal V v).symm.trans (terminal_block pr pk sk' g F₀ fb ch ct legal V v)

theorem branch_tag (mode : Measured.Mode) (pr : Ietf.Primitives) (r : Request p (Derive p))
    (y : Pair p) (v : Input p Z) (t : Option (Derive p)) (k : Field p) :
    Measured.branch mode pr r (tag y v) t k=tag y (Measured.branch mode pr r v t k) := by
  ext ⟨⟨u,z⟩,h⟩
  by_cases ok : u=some y
  · have same := MeasNoRecord.projected_coordinate pr r (tag y v) v (u,z) z
        (fun db => by simp [tag,ok]) t h
    simp only [tag,WithLp.equiv_symm_apply,PiLp.toLp_apply,if_pos ok,Measured.branch] at same ⊢
    rw [same]
  · have zero := MeasNoRecord.projected_coordinate pr r (tag y v) (0 : Input p Z) (u,z) z
        (fun db => by simp [tag,ok]) t h
    rw [MeasNoRecord.projected_zero] at zero
    simp only [tag,WithLp.equiv_symm_apply,PiLp.toLp_apply,if_neg ok,Measured.branch] at zero ⊢
    rw [zero];simp

theorem tag_mass (E : Finset Z) (y : Pair p) (v : Input p Z) :
    acceptMass (Figure5MeasuredCCA.visibleEvent (p:=p) E) (tag y v) = acceptMass (E ×ˢ Finset.univ) v := by
  simp only [acceptMass,Figure5MeasuredCCA.visibleEvent,Finset.sum_filter,Finset.sum_product,
    Fintype.sum_prod_type]
  rw [Finset.sum_comm]
  calc
    _ = ∑ z, if z∈E then ∑ d, ‖v (z,d)‖^2 else 0 := by
      apply Finset.sum_congr rfl;intro z _
      by_cases ez : z∈E
      · simp only [ez,if_true,tag,WithLp.equiv_symm_apply,PiLp.toLp_apply]
        rw [Finset.sum_comm];simp [apply_ite]
      · simp [ez]
    _ = _ := by
      rw [←Finset.sum_filter]
      apply Finset.sum_congr _ (fun _ _ => rfl)
      ext x; simp

private theorem run_one {X W : Type} [LinearOrder X] [Fintype X] [Fintype W]
    (pr : Ietf.Primitives) (r : Request p X) (E : Field p → Finset (W × DB X (G2Answer p)))
    (v : Sequence.Ket X (G2Answer p) W) :
    Measured.run .sim pr (.decap r (fun k => .done (E k))) v =
      ∑ o : Option X × Field p, acceptMass (E o.2) (Measured.branch .sim pr r v o.1 o.2) := rfl

theorem terminal_tag (pr : Ietf.Primitives) (r : Request p (Derive p)) (V : Field p → Finset Z)
    (y : Pair p) (v : Input p Z) :
    Measured.run .sim pr (.decap r (fun k => .done (Figure5MeasuredCCA.visibleEvent (V k)))) (tag y v) =
      Measured.run .sim pr (terminal r V) v := by
  rw [terminal,run_one,run_one]
  apply Finset.sum_congr rfl;intro o _
  rw [branch_tag]
  have e := tag_mass (V o.2) y (Measured.branch .sim pr r v o.1 o.2)
  unfold acceptMass at e ⊢
  apply e.trans
  apply Finset.sum_congr _ (fun _ _ => rfl)
  ext i; simp

end
end Frodo.Security.Figure5ExtractSchedule

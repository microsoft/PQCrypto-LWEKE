import SecurityProofs.Lattice.Covariance
import Mathlib.Analysis.InnerProductSpace.Adjoint

/-! An explicit positive square root of the completed-square BDD precision.
Its perpendicular scale is 1/r. Its scale along the displacement is
sqrt(s²+r²‖v‖²)/(rs). The formula also applies at displacement zero. -/
namespace Frodo.Security.Lattice.BDDRoot
open BDDKernel BDDCovariance
open scoped InnerProductSpace
noncomputable section
variable {E : Type*} [NormedAddCommGroup E] [InnerProductSpace ℝ E]

private def op (a b : ℝ) (v : E) : E →L[ℝ] E :=
  a • ContinuousLinearMap.id ℝ E + b • (innerSL ℝ v).smulRight v

private theorem op_apply (a b : ℝ) (v x : E) :
    op a b v x = a • x + (b*⟪v,x⟫_ℝ) • v := by
  simp [op,smul_smul]

private theorem op_inner (a b : ℝ) (v x y : E) :
    ⟪op a b v x,y⟫_ℝ = ⟪x,op a b v y⟫_ℝ := by
  simp only [op_apply,inner_add_left,inner_add_right,real_inner_smul_left,real_inner_smul_right,
    real_inner_comm x v]
  ring

private theorem op_comp (a b g h : ℝ) (v x : E) :
    op a b v (op g h v x) = op (a*g) (a*h+b*(g+h*‖v‖^2)) v x := by
  simp only [op_apply,smul_add,smul_smul,inner_add_right,real_inner_smul_right,real_inner_self_eq_norm_sq]
  rw [add_assoc,←add_smul]
  congr 2
  ring

private theorem comm (a b g h : ℝ) (v x : E) :
    op a b v (op g h v x) = op g h v (op a b v x) := by
  rw [op_comp,op_comp,mul_comm a g]
  congr 2
  ring

private def correction (r s : ℝ) (v : E) := r/(s*(s+Real.sqrt (variance r s v)))

private theorem square {r s : ℝ} (hr : 0 < r) (hs : 0 < s) (v x : E) :
    op r⁻¹ (correction r s v) v (op r⁻¹ (correction r s v) v x) = precisionOp r s v x := by
  let D := Real.sqrt (variance r s v)
  let b := correction r s v
  have pos : 0 < variance r s v := by unfold variance; positivity
  have hD : 0 < D := Real.sqrt_pos.mpr pos
  have hsum : s+D ≠ 0 := (add_pos hs hD).ne'
  have diff : r^2*‖v‖^2 = (D-s)*(s+D) := by
    have h := Real.sq_sqrt pos.le
    change D^2 = s^2 + r^2*‖v‖^2 at h
    linarith only [h]
  have ev : r⁻¹+b*‖v‖^2 = D/(r*s) := by
    have h : b*‖v‖^2 = (D-s)/(r*s) := by
      calc
        _ = (r^2*‖v‖^2)/(r*s*(s+D)) := by dsimp only [b,correction,D]; field_simp [hr.ne',hs.ne',hsum]
        _ = _ := by rw [diff]; field_simp [hr.ne',hs.ne',hsum]
    rw [h]
    field_simp [hr.ne',hs.ne']
    ring
  have scalar : r⁻¹*b + b*(r⁻¹+b*‖v‖^2) = (s^2)⁻¹ := by
    rw [ev]
    change r⁻¹*(r/(s*(s+D)))+(r/(s*(s+D)))*(D/(r*s)) = _
    field_simp [hr.ne',hs.ne',hsum]
  rw [op_comp]
  change op (r⁻¹*r⁻¹) (r⁻¹*b + b*(r⁻¹+b*‖v‖^2)) v x = _
  rw [scalar,op_apply,precisionOp,show r⁻¹*r⁻¹ = (r^2)⁻¹ by rw [sq,mul_inv_rev],real_inner_comm v x]
  simp only [div_eq_inv_mul]

/-- Invert a scalar times the identity plus the rank-one correction. -/
private def opEquiv (a b : ℝ) (ha : 0 < a) (hb : 0 ≤ b) (v : E) : E ≃L[ℝ] E :=
  let c := a+b*‖v‖^2
  let k := -b/(a*c)
  have hc : c ≠ 0 := (add_pos_of_pos_of_nonneg ha (mul_nonneg hb (sq_nonneg _))).ne'
  have right (x : E) : op a b v (op a⁻¹ k v x) = x := by
    have scalar : a*k+b*(a⁻¹+k*‖v‖^2) = 0 := by
      dsimp only [k]
      field_simp [ha.ne',hc]
      dsimp only [c]; ring
    rw [op_comp,scalar,mul_inv_cancel₀ ha.ne',op_apply]
    simp
  ContinuousLinearEquiv.equivOfInverse (op a b v) (op a⁻¹ k v)
    (fun x => (comm _ _ _ _ v x).trans (right x)) right

def iso (r s : ℝ) (hr : 0 < r) (hs : 0 < s) (v : E) : E ≃L[ℝ] E :=
  opEquiv r⁻¹ (correction r s v) (inv_pos.mpr hr) (by unfold correction; positivity) v

theorem iso_norm_sq (r s : ℝ) (hr : 0 < r) (hs : 0 < s) (v x : E) :
    ‖iso r s hr hs v x‖^2 = precision r s v x := by
  rw [←real_inner_self_eq_norm_sq,←precision_form]
  exact (op_inner r⁻¹ (correction r s v) v (iso r s hr hs v x) x).symm.trans
    (congrArg (fun y : E => ⟪y,x⟫_ℝ) (square hr hs v x))

private theorem op_adjoint [CompleteSpace E] (a b : ℝ) (v : E) :
    (op a b v).adjoint = op a b v := by
  ext x
  apply ext_inner_right ℝ
  intro y
  rw [ContinuousLinearMap.adjoint_inner_left,op_inner]

theorem iso_adjoint [CompleteSpace E] (r s : ℝ) (hr : 0 < r) (hs : 0 < s) (v : E) :
    (iso r s hr hs v).toContinuousLinearMap.adjoint = (iso r s hr hs v).toContinuousLinearMap :=
  op_adjoint _ _ v

theorem inverse_adjoint [CompleteSpace E] (r s : ℝ) (hr : 0 < r) (hs : 0 < s) (v : E) :
    (iso r s hr hs v).symm.toContinuousLinearMap.adjoint = (iso r s hr hs v).symm.toContinuousLinearMap :=
  op_adjoint _ _ v

theorem inv_adjoint_norm_sq [CompleteSpace E] (r s : ℝ) (hr : 0 < r) (hs : 0 < s) (v y : E) :
    ‖(iso r s hr hs v).symm.toContinuousLinearMap.adjoint y‖^2 = dualForm r s v y := by
  let A := iso r s hr hs v
  have product (x : E) : A (A x) = precisionOp r s v x := square hr hs v x
  have invsq : A.symm (A.symm y) = inverseOp r s v y := by
    rw [←inverse_precision hr hs v (A.symm (A.symm y)),←product]
    simp
  rw [inverse_adjoint,←real_inner_self_eq_norm_sq]
  change ⟪A.symm y,A.symm y⟫_ℝ = _
  calc
    _ = ⟪A.symm (A.symm y),y⟫_ℝ := (op_inner _ _ v (A.symm y) y).symm
    _ = _ := congrArg (fun w : E => ⟪w,y⟫_ℝ) invsq

end
end Frodo.Security.Lattice.BDDRoot

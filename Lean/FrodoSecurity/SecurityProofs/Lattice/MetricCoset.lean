import SecurityProofs.Lattice.BasisMetric

/-! Assemble the actual BDD Gaussian series and the dual-lattice promise
for a full DGS basis after changing coordinates by a precision square root. -/
namespace Frodo.Security.Lattice.BDDMetricCoset
open BDDPrimalFold BDDPrimalAgreement BDDBasisMetric BDDCovariance
open scoped InnerProductSpace NNReal ENNReal BigOperators Real
noncomputable section

def var : ℝ≥0 := ⟨1/(2*π),by positivity⟩
theorem var_ne : var ≠ 0 := by rw [←NNReal.coe_ne_zero]; exact ne_of_gt (show 0 < 1/(2*π) by positivity)

def cosetMass (q R s : ℝ) (D : E n ≃L[ℝ] E n) (v t : E n) : ℝ≥0∞ :=
  ∑' z : ZGrid (Fin n), ENNReal.ofReal (Real.exp
    (-π * BDDKernel.precision R s v (q • D ((coords n).symm (z:Arr n))+t)))

def coordShift (q : ℝ) (D : E n ≃L[ℝ] E n) (t : E n) : Arr n :=
  coords n (D.symm (q⁻¹ • t))

private theorem norm2 (u : E n) : (∑ i, (u i)^2) = ‖u‖^2 := by
  rw [PiLp.norm_sq_eq_of_L2]; simp only [Real.norm_eq_abs,sq_abs]

theorem weight_eq (q : ℝ) (hq : 0 < q) (D P : E n ≃L[ℝ] E n) (k : IVec n) :
    BDDWrappedDensity.weight (matrix (array (transform q hq D P))) var k =
      Real.exp (-π * ‖P.symm.toContinuousLinearMap.adjoint (q⁻¹ • freq D k)‖^2) := by
  unfold BDDWrappedDensity.weight
  simp only [dual_apply,norm2,backward]
  apply congrArg Real.exp
  change -(2 * π^2*(1/(2*π)))*_ = _
  field_simp [Real.pi_ne_zero]

theorem mass_eq {q R s : ℝ} (hq : 0 < q) (D P : E n ≃L[ℝ] E n) (v t : E n)
    (hp : ∀ x, ‖P x‖^2 = BDDKernel.precision R s v x) :
    mass n (array (transform q hq D P)) var (coordShift q D t) = cosetMass q R s D v t := by
  apply tsum_congr; intro z
  apply congrArg ENNReal.ofReal; apply congrArg Real.exp
  let u := (coords n).symm ((z:Arr n)+coordShift q D t)
  have h : ((array (transform q hq D P)).symm ((z:Arr n)+coordShift q D t)) =
      coords n ((transform q hq D P).symm u) := rfl
  have physically : q • D u = q • D ((coords n).symm (z:Arr n)) + t := by
    simp only [u,map_add,coordShift,ContinuousLinearEquiv.symm_apply_apply,
      ContinuousLinearEquiv.apply_symm_apply,smul_add,smul_smul,mul_inv_cancel₀ hq.ne',one_smul]
  rw [h]
  change -(∑ i, (((transform q hq D P).symm u) i)^2)/(2*(var:ℝ)) = _
  rw [norm2,forward,physically,hp]
  change -_/(2*(1/(2*π))) = _
  field_simp [Real.pi_ne_zero]

theorem norm_const (T : Arr n ≃L[ℝ] Arr n) : normalizer n T var = covol T := by
  have h : 2*π*(var:ℝ)=1 := by change 2*π*(1/(2*π))=1; field_simp [Real.pi_ne_zero]
  simp [normalizer,h]

/-- Transport summability and the dual tail from the actual lattice
points to integer Fourier indices, including the zero coefficient. -/
theorem smooth_basis {C α q r R η ε : ℝ} (hc : 1 < C) (ha : 0 < α) (hq : 0 < q)
    (hr : 0 < r) (hR : r ≤ R) (hη : 0 ≤ η) (width : C*q*η ≤ r) (D P : E n ≃L[ℝ] E n)
    (smooth : SmoothingAt (lattice D) η ε) (x : E n) (near : ‖x‖ ≤ BDDOHCP.radius C α q r)
    (hd : ∀ u, ‖P.symm.toContinuousLinearMap.adjoint u‖^2 = dualForm R (α/C) (q⁻¹ • x) u) :
    let T := array (transform q hq D P)
    Summable (BDDWrappedDensity.weight (matrix T) var) ∧ BDDWrappedDensity.tail (matrix T) var ≤ ε := by
  classical
  let W := BDDWrappedDensity.weight (matrix (array (transform q hq D P))) var
  let a := fun k : {y : E n // y ∈ lattice D ∧ y ≠ 0} =>
    Real.exp (-π * dualForm R (α/C) (q⁻¹ • x) (q⁻¹ • k.val))
  have source := smoothed_coset hc ha hq hr hR hη width (lattice D) smooth x near
  change Summable a ∧ ∑' i, a i ≤ ε at source
  let NZ : Set (IVec n) := {k | k ≠ 0}
  have eq (k : NZ) : W k.val = a (nonzeroEquiv D k) := by
    change BDDWrappedDensity.weight _ _ _ = _
    rw [weight_eq,hd]
    rfl
  have sums : Summable (W ∘ (Subtype.val : NZ → IVec n)) :=
    ((nonzeroEquiv D).summable_iff.mpr source.1).congr (fun k => (eq k).symm)
  have finite : NZᶜ.Finite := by
    have e : NZᶜ = {0} := by ext k; simp [NZ]
    rw [e]; exact Set.finite_singleton _
  refine ⟨sums.add_compl (finite.summable W),?_⟩
  calc
    BDDWrappedDensity.tail _ var = ∑' i : NZ, W i.val := by
      rw [tsum_subtype]; apply tsum_congr; intro k
      by_cases h : k=0 <;> simp [Set.indicator,NZ,h,W]
    _ = ∑' i, a i := (tsum_congr eq).trans ((nonzeroEquiv D).tsum_eq a)
    _ ≤ ε := source.2

end
end Frodo.Security.Lattice.BDDMetricCoset

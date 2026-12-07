import SecurityProofs.Lattice.PrimalSmoothing
import SecurityProofs.Lattice.Covariance
import Mathlib.Analysis.InnerProductSpace.Adjoint
import Mathlib.Analysis.InnerProductSpace.PiL2

/-! Arbitrary Euclidean coordinates for the dual of a lattice given by
its DGS basis. Adjoint transport computes the actual Fourier frequencies,
including the q scaling and the precision transformation. -/
namespace Frodo.Security.Lattice.BDDBasisMetric
open BDDPrimalFold BDDGaussianFourier
open scoped InnerProductSpace BigOperators Real
noncomputable section
abbrev E (n : ℕ) := EuclideanSpace ℝ (Fin n)
abbrev Arr (n : ℕ) := Fin n → ℝ
abbrev IVec (n : ℕ) := Fin n → ℤ

def coords (n : ℕ) : E n ≃L[ℝ] Arr n := PiLp.continuousLinearEquiv 2 ℝ _
def ints (k : IVec n) : E n := (coords n).symm fun i => (k i:ℝ)
/-- Integer coordinates of every point in the standard grid, including
the exact inverse used to reindex primal cosets. -/
def gridEquiv (n : ℕ) : ZGrid (Fin n) ≃ IVec n :=
  ((Pi.basisFun ℝ (Fin n)).restrictScalars ℤ).equivFun.toEquiv

theorem gridE (n : ℕ) (z : ZGrid (Fin n)) :
    (coords n).symm (z : Arr n) = ints (gridEquiv n z) := by
  apply (coords n).injective; funext i
  change (z:Arr n) i = ((gridEquiv n z i : ℤ):ℝ)
  exact ((Pi.basisFun ℝ (Fin n)).restrictScalars_repr_apply ℤ z i).symm

def array (F : E n ≃L[ℝ] E n) : Arr n ≃L[ℝ] Arr n := ((coords n).symm.trans F).trans (coords n)
def freq (D : E n ≃L[ℝ] E n) (k : IVec n) : E n := D.symm.toContinuousLinearMap.adjoint (ints k)
def lattice (D : E n ≃L[ℝ] E n) : Set (E n) := Set.range (freq D)

private theorem int_injective : Function.Injective (ints (n:=n)) := by
  intro a b h; funext i
  have e := congrFun ((coords n).symm.injective h) i
  exact_mod_cast e

private theorem freq_injective (D : E n ≃L[ℝ] E n) : Function.Injective (freq D) := by
  intro a b h
  apply int_injective
  apply ext_inner_right ℝ
  intro x
  have e := congrArg (fun z => ⟪z,D x⟫_ℝ) h
  simpa only [freq,ContinuousLinearMap.adjoint_inner_left,ContinuousLinearEquiv.coe_coe,
    ContinuousLinearEquiv.symm_apply_apply] using e

@[simp] theorem freq_zero (D : E n ≃L[ℝ] E n) : freq D 0 = 0 := by
  have hi : ints (0:IVec n) = 0 := by ext; simp [ints,coords]
  simp only [freq,hi,map_zero]

def nonzeroEquiv (D : E n ≃L[ℝ] E n) :
    {k : IVec n // k ≠ 0} ≃ {x : E n // x ∈ lattice D ∧ x ≠ 0} where
  toFun k := ⟨freq D k,⟨k,rfl⟩,fun e => k.property (freq_injective D (e.trans (freq_zero D).symm))⟩
  invFun x := ⟨x.property.1.choose,fun e => x.property.2 (by rw [←x.property.1.choose_spec,e,freq_zero])⟩
  left_inv k := Subtype.ext (freq_injective D (Classical.choose_spec (show ∃ a, freq D a = freq D k from ⟨k,rfl⟩)))
  right_inv x := Subtype.ext x.property.1.choose_spec

/-- The primal lattice represented by D⁻ᵀℤⁿ consists exactly of vectors
pairing integrally with all vectors in the DGS lattice Dℤⁿ. -/
theorem lattice_iff (D : E n ≃L[ℝ] E n) (y : E n) :
    y ∈ lattice D ↔ ∀ z : IVec n, ∃ j : ℤ, ⟪y,D (ints z)⟫_ℝ = (j:ℝ) := by
  constructor
  · rintro ⟨k,rfl⟩ z
    refine ⟨∑ i, k i*z i,?_⟩
    simp only [freq,ContinuousLinearMap.adjoint_inner_left,ContinuousLinearEquiv.coe_coe,
      ContinuousLinearEquiv.symm_apply_apply,PiLp.inner_apply,RCLike.inner_apply,star_trivial,Int.cast_sum,Int.cast_mul]
    change (∑ i, (z i:ℝ)*(k i:ℝ)) = _
    simp only [mul_comm]
  · intro h
    classical
    let e (j : Fin n) : IVec n := Pi.single j 1
    have es (j : Fin n) : ints (e j) = EuclideanSpace.single j 1 := by
      ext i; by_cases hi : i=j <;> simp [ints, e, Pi.single_apply, EuclideanSpace.single, PiLp.toLp_apply, hi, coords]
    let k : IVec n := fun j => (h (e j)).choose
    have ys : D.toContinuousLinearMap.adjoint y = ints k := by
      ext j
      have h1 : ⟪y,D (ints (e j))⟫_ℝ = (k j:ℝ) := (h (e j)).choose_spec
      rw [es] at h1
      change ⟪y,D.toContinuousLinearMap (EuclideanSpace.single j 1)⟫_ℝ = _ at h1
      rw [←ContinuousLinearMap.adjoint_inner_left,EuclideanSpace.inner_single_right] at h1
      simpa [ints, coords, PiLp.toLp_apply, mul_one, one_mul] using h1
    refine ⟨k,?_⟩
    apply ext_inner_right ℝ; intro x
    simp only [freq,←ys,ContinuousLinearMap.adjoint_inner_left,ContinuousLinearEquiv.coe_coe,
      ContinuousLinearEquiv.apply_symm_apply]

/-- Product-space formula for the Fourier frequency of an arbitrary
coordinate map, expressed by the Hilbert-space adjoint. -/
theorem dual_apply (F : E n ≃L[ℝ] E n) (k : IVec n) (j : Fin n) :
    dual (matrix (array F)) k j = (F.toContinuousLinearMap.adjoint (ints k)) j := by
  have eq := ContinuousLinearMap.adjoint_inner_left F.toContinuousLinearMap (EuclideanSpace.single j 1) (ints k)
  rw [EuclideanSpace.inner_single_right] at eq
  change ∑ i, (k i:ℝ) * F (EuclideanSpace.single j 1) i = _
  simp only [PiLp.inner_apply, real_inner_eq_re_inner, RCLike.re_to_real] at eq
  simpa [ints, coords, PiLp.toLp_apply, mul_one, one_mul, mul_comm] using eq.symm

def scale (q : ℝ) (hq : 0 < q) : E n ≃L[ℝ] E n :=
  (LinearEquiv.smulOfNeZero ℝ (E n) q hq.ne' : E n ≃ₗ[ℝ] E n).toContinuousLinearEquiv

def transform (q : ℝ) (hq : 0 < q) (D P : E n ≃L[ℝ] E n) :=
  (P.symm.trans D.symm).trans (scale q hq).symm

theorem forward (q : ℝ) (hq : 0 < q) (D P : E n ≃L[ℝ] E n) (u : E n) :
    ((transform q hq D P).symm u) = P (q • D u) := by
  change P (D (q • u)) = _; rw [map_smul]

theorem backward (q : ℝ) (hq : 0 < q) (D P : E n ≃L[ℝ] E n) (k : IVec n) :
    (transform q hq D P).toContinuousLinearMap.adjoint (ints k) =
      P.symm.toContinuousLinearMap.adjoint (q⁻¹ • freq D k) := by
  apply ext_inner_right ℝ; intro x
  simp only [ContinuousLinearMap.adjoint_inner_left,freq,real_inner_smul_left,ContinuousLinearEquiv.coe_coe]
  change ⟪ints k,q⁻¹ • D.symm (P.symm x)⟫_ℝ = _
  rw [real_inner_smul_right]

end
end Frodo.Security.Lattice.BDDBasisMetric

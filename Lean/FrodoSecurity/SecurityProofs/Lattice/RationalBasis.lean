import SecurityProofs.Lattice.FiniteDecoder.Rational
import Mathlib.LinearAlgebra.Matrix.NonsingularInverse

/-! Construct both decoder bases from a single rational primal matrix A.
Its columns generate the target lattice. The columns of A⁻ᵀ generate the
dual sampling lattice. Only the proof uses Euclidean real operators. -/
namespace Frodo.Security.Lattice.BDDApprox
open BDDBasisMetric
open scoped Matrix
variable {n : ℕ}

abbrev RationalMatrix (n : ℕ) := Matrix (Fin n) (Fin n) ℚ

def inverseQ (A : RationalMatrix n) : RationalMatrix n := A.det⁻¹ • A.adjugate

def basesOfPrimal (A : RationalMatrix n) : Bases n := ⟨(inverseQ A).transpose,A⟩

theorem inverseQ_eq (A : RationalMatrix n) : inverseQ A=A⁻¹ := by
  rw [Matrix.inv_def,Ring.inverse_eq_inv];rfl

noncomputable section
private def castMatrix (A : RationalMatrix n) : Matrix (Fin n) (Fin n) ℝ := (Rat.castHom ℝ).mapMatrix A

private def action (A : RationalMatrix n) : E n →ₗ[ℝ] E n := Matrix.toEuclideanLin (castMatrix A)

private theorem action_point (A : RationalMatrix n) (x : RationalPoint n) :
    point (mulQ A x) = action A (point x) := by
  ext i
  change ((∑ j,A i j*x j : ℚ):ℝ)=∑ j,(A i j:ℝ)*(x j:ℝ)
  push_cast; rfl

private theorem action_inverse (A B : RationalMatrix n) (inverse : A*B=1) :
    (action A).comp (action B)=LinearMap.id := by
  have inv : castMatrix A*castMatrix B=1 := by
    change (Rat.castHom ℝ).mapMatrix A*(Rat.castHom ℝ).mapMatrix B=1
    rw [←map_mul,inverse,map_one]
  ext x i
  change (castMatrix A *ᵥ (castMatrix B *ᵥ (WithLp.equiv 2 _ x))) i = x i
  rw [Matrix.mulVec_mulVec,inv,Matrix.one_mulVec];rfl

private theorem action_transpose (A : RationalMatrix n) :
    action A.transpose=LinearMap.adjoint (action A) := by
  unfold action
  rw [←Matrix.toEuclideanLin_conjTranspose_eq_adjoint (castMatrix A),
    Matrix.conjTranspose_eq_transpose_of_trivial];rfl

private def dualLinear (A : RationalMatrix n) (h : A.det≠0) : E n ≃ₗ[ℝ] E n :=
  LinearEquiv.ofLinear (action (inverseQ A).transpose) (action A.transpose)
    (action_inverse _ _ (by rw [inverseQ_eq,←Matrix.transpose_mul,Matrix.mul_nonsing_inv A (isUnit_iff_ne_zero.mpr h),Matrix.transpose_one]))
    (action_inverse _ _ (by rw [inverseQ_eq,←Matrix.transpose_mul,Matrix.nonsing_inv_mul A (isUnit_iff_ne_zero.mpr h),Matrix.transpose_one]))

/-- Real embedding of the DGS basis computed from the rational primal input. -/
def dualOfPrimal (A : RationalMatrix n) (h : A.det≠0) : E n ≃L[ℝ] E n := (dualLinear A h).toContinuousLinearEquiv

private theorem clm_adjoint_apply (A : RationalMatrix n) (x : E n) :
    ((LinearMap.toContinuousLinearMap (action A)).adjoint) x=action A.transpose x := by
  rw [←LinearMap.adjoint_toContinuousLinearMap,←action_transpose];rfl

private theorem point_int (k : IVec n) : point (vecQ k)=ints k := by
  ext i;change (((k i:ℤ):ℚ):ℝ)=(k i:ℝ);norm_cast

theorem represents_of_primal (A : RationalMatrix n) (h : A.det≠0) :
    Represents (basesOfPrimal A) (dualOfPrimal A h) := by
  constructor
  · intro k
    change point (mulQ (inverseQ A).transpose (vecQ k))=action (inverseQ A).transpose (ints k)
    rw [action_point,point_int]
  · intro k
    change point (mulQ A (vecQ k))=(LinearMap.toContinuousLinearMap (action A.transpose)).adjoint (ints k)
    rw [clm_adjoint_apply,Matrix.transpose_transpose,action_point,point_int]
  · intro x
    change point (mulQ (inverseQ A).transpose.transpose x)=(LinearMap.toContinuousLinearMap (action (inverseQ A).transpose)).adjoint (point x)
    rw [clm_adjoint_apply,action_point]

end
end Frodo.Security.Lattice.BDDApprox

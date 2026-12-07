import SecurityProofs.Lattice.DGSFiber
import SecurityProofs.Lattice.Samples

/-! The row label computed from a public BDD target in the physical Euclidean
metric. The same sampled DGS point supplies the row and the projected error.
An integer shift gives the common masked secret after rounding. -/
namespace Frodo.Security.Lattice.BDDTargetRows

open BDDBasisMetric MeasureTheory
open scoped BigOperators InnerProductSpace
noncomputable section

def post (q : ℕ) (secret : Fin n → ZMod q) (ay : (Fin n → ZMod q) × ℝ) :
    (Fin n → ZMod q) × ZMod q :=
  (ay.1, dot ay.1 secret + discretize q ay.2)

theorem post_measurable (q : ℕ) [NeZero q] (secret : Fin n → ZMod q) :
    Measurable (post q secret) := by
  exact measurable_fst.prodMk (((Measurable.of_discrete (f := fun a => dot a secret)).comp
    measurable_fst).add ((discretize_measurable q).comp measurable_snd))

/-- The row generator uses the public target, a shared mask, a DGS sample and
independent scalar noise. -/
def publicRow (q : ℕ) (D : E n ≃L[ℝ] E n) (target : E n) (mask : Fin n → ZMod q)
    (k : IVec n) (e : ℝ) : (Fin n → ZMod q) × ZMod q :=
  (BDDDGSFiber.row q k, discretize q
    (⟪D (ints k), target + freq D (fun i => ((mask i).val : ℤ))⟫_ℝ / q + e))

/-- The arbitrary DGS basis and its inverse adjoint cancel in the integer
pairing of the sample and a vector of the primal lattice. -/
theorem pairing (D : E n ≃L[ℝ] E n) (k z : IVec n) :
    ⟪D (ints k), freq D z⟫_ℝ = ((∑ i, k i * z i : ℤ) : ℝ) := by
  rw [real_inner_comm]
  simp only [freq, ContinuousLinearMap.adjoint_inner_left, ContinuousLinearEquiv.coe_coe,
    ContinuousLinearEquiv.symm_apply_apply, PiLp.inner_apply, RCLike.inner_apply, star_trivial,
    Int.cast_sum, Int.cast_mul]
  rfl

/-- A single pointwise identity for the observed public row. The coordinates
of the nearest lattice point may be used for the ideal-law proof while the
sampling procedure only sees their physical sum with the displacement. -/
theorem public_eq (q : ℕ) [NeZero q] (D : E n ≃L[ℝ] E n) (z : IVec n)
    (x : E n) (mask : Fin n → ZMod q) (k : IVec n) (e : ℝ) :
    publicRow q D (freq D z + x) mask k e =
      post q (BDDSamples.secret q z mask)
        (BDDDGSFiber.row q k, ⟪D (ints k), (q : ℝ)⁻¹ • x⟫_ℝ + e) := by
  let M : IVec n := fun i => ((mask i).val : ℤ)
  let j : ℤ := (∑ i, k i * z i) + ∑ i, k i * M i
  have shift : ⟪D (ints k), (freq D z + x) + freq D M⟫_ℝ / q + e =
      (j : ℝ) / q + (⟪D (ints k), (q:ℝ)⁻¹ • x⟫_ℝ + e) := by
    simp only [inner_add_right, pairing, real_inner_smul_right, j, Int.cast_add, div_eq_mul_inv]
    ring
  have mod_j : (j : ZMod q) = dot (BDDDGSFiber.row q k) (BDDSamples.secret q z mask) := by
    simp only [j, M, BDDDGSFiber.row, BDDSamples.secret, dot, mul_add, Finset.sum_add_distrib,
      Int.cast_add, Int.cast_sum, Int.cast_mul, Int.cast_natCast, ZMod.natCast_zmod_val]
  apply Prod.ext
  · rfl
  change discretize q (⟪D (ints k), (freq D z + x) + freq D M⟫_ℝ / q + e) = _
  rw [shift, discretize_signal, mod_j]
  rfl

end
end Frodo.Security.Lattice.BDDTargetRows

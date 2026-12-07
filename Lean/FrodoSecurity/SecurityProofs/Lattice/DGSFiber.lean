import SecurityProofs.Lattice.MetricCoset
import SecurityProofs.Lattice.RankOne
import SecurityProofs.Shared.Renyi
import Mathlib.Probability.ProbabilityMassFunction.Constructions

/-! Exact residue decomposition of a discrete Gaussian on an arbitrary full-rank
Euclidean lattice. Every integer coordinate vector occurs once, including vectors
with negative coordinates. The Gaussian normalizer is positive and finite for
every positive width. -/
namespace Frodo.Security.Lattice.BDDDGSFiber

open BDDBasisMetric BDDPrimalFold
open scoped Real ENNReal BigOperators
noncomputable section

def row (q : ℕ) (k : IVec n) : Fin n → ZMod q := fun i => (k i : ZMod q)

private def residueEquiv (q n : ℕ) [NeZero q] :
    ((Fin n → ZMod q) × IVec n) ≃ IVec n where
  toFun p i := ((p.1 i).val : ℤ) + (q : ℤ) * p.2 i
  invFun k := (row q k, fun i => k i / (q : ℤ))
  left_inv := by
    rintro ⟨a,z⟩
    apply Prod.ext <;> funext i
    · simp [row]
    · change ((a i).val + (q : ℤ) * z i) / (q : ℤ) = z i
      have hq : (q : ℤ) ≠ 0 := by exact_mod_cast (NeZero.ne q)
      have small : ((a i).val : ℤ) < (q : ℤ) := by exact_mod_cast (a i).val_lt
      rw [Int.add_mul_ediv_left _ _ hq, Int.ediv_eq_zero_of_lt (by positivity) small, zero_add]
  right_inv k := by
    funext i
    change ((k i : ZMod q).val : ℤ) + q * (k i / q) = k i
    rw [ZMod.val_intCast, add_comm, Int.mul_ediv_add_emod]

/-- The public residue and the integer translate within its coset parameterize
the entire discrete Gaussian sample space. -/
def fiberEquiv (q n : ℕ) [NeZero q] :
    ((Fin n → ZMod q) × ZGrid (Fin n)) ≃ IVec n :=
  (Equiv.prodCongr (Equiv.refl _) (gridEquiv n)).trans (residueEquiv q n)

@[simp] theorem row_fiber {q n : ℕ} [NeZero q] (a : Fin n → ZMod q) (z : ZGrid (Fin n)) :
    row q (fiberEquiv q n (a,z)) = a := by
  exact congrArg Prod.fst ((fiberEquiv q n).symm_apply_apply (a,z))

def rowShift (D : E n ≃L[ℝ] E n) (a : Fin n → ZMod q) : E n :=
  D (ints fun i => ((a i).val : ℤ))

/-- Coset coordinates in the original Euclidean metric. -/
theorem physical {q : ℕ} [NeZero q] (D : E n ≃L[ℝ] E n) (a : Fin n → ZMod q)
    (z : ZGrid (Fin n)) :
    D (ints (fiberEquiv q n (a,z))) =
      (q : ℝ) • D ((coords n).symm (z : Arr n)) + rowShift D a := by
  rw [gridE, rowShift, ← map_smul, ← map_add]
  apply congrArg D
  ext i
  change ((((a i).val : ℤ) + (q : ℤ) * gridEquiv n z i : ℤ) : ℝ) =
    (q : ℝ) * (gridEquiv n z i : ℤ) + ((a i).val : ℤ)
  push_cast
  ring

/-- Disintegrating a nonnegative lattice sum into residues and translates is exact. -/
theorem fiber_sum (q : ℕ) [NeZero q] (f : IVec n → ℝ≥0∞) :
    ∑' k, f k = ∑' (a : Fin n → ZMod q) (z : ZGrid (Fin n)), f (fiberEquiv q n (a,z)) := by
  exact ((fiberEquiv q n).tsum_eq f).symm.trans (ENNReal.tsum_prod' (f := fun p => f (fiberEquiv q n p)))

/-- The completed-square kernel restricted to a residue is the primal coset mass
used in the residual smoothing theorem. -/
theorem fiber_cosetMass {q : ℕ} [NeZero q] (R s : ℝ) (D : E n ≃L[ℝ] E n)
    (v t : E n) (a : Fin n → ZMod q) :
    (∑' z : ZGrid (Fin n), ENNReal.ofReal (Real.exp (-π * BDDKernel.precision R s v
      (D (ints (fiberEquiv q n (a,z))) + t)))) =
      BDDMetricCoset.cosetMass (q : ℝ) R s D v (rowShift D a + t) := by
  unfold BDDMetricCoset.cosetMass
  simp only [physical, add_assoc]

def weight (D : E n ≃L[ℝ] E n) (R : ℝ) (k : IVec n) : ℝ :=
  Real.exp (-π * (‖D (ints k)‖^2 / R^2))

def normalizer (D : E n ≃L[ℝ] E n) (R : ℝ) : ℝ≥0∞ :=
  ∑' k, ENNReal.ofReal (weight D R k)

theorem summable (D : E n ≃L[ℝ] E n) (R : ℝ) (hR : 0 < R) :
    Summable (weight D R) := by
  let C := max 1 ‖D.symm.toContinuousLinearMap‖
  have hC : 0 < C := lt_of_lt_of_le zero_lt_one (le_max_left _ _)
  let a := 1 / (C*R)^2
  have ha : 0 < a := by dsimp [a]; positivity
  have hs := (Renyi.hasSum_tapeMass n (fun j => (Real.exp_pos _).le)
    (BDDRankOne.dual_summable ha).hasSum).summable
  apply Summable.of_nonneg_of_le (fun k => (Real.exp_pos _).le) _ hs
  intro k
  have hnorm : ‖ints k‖ ≤ C*‖D (ints k)‖ := by
    calc
      _ = ‖D.symm (D (ints k))‖ := by rw [D.symm_apply_apply]
      _ ≤ _ := (D.symm.toContinuousLinearMap.le_opNorm _).trans
        (mul_le_mul_of_nonneg_right (le_max_right _ _) (norm_nonneg _))
  have bound : ‖ints k‖^2/(C*R)^2 ≤ ‖D (ints k)‖^2/R^2 := by
    apply (div_le_div_iff₀ (by positivity) (by positivity)).mpr
    simpa only [mul_pow, mul_assoc, mul_left_comm, mul_comm] using
      mul_le_mul_of_nonneg_right (pow_le_pow_left₀ (norm_nonneg _) hnorm 2) (sq_nonneg R)
  have hn : (∑ i, ((k i : ℤ) : ℝ)^2) = ‖ints k‖^2 := by
    rw [PiLp.norm_sq_eq_of_L2]; simp only [Real.norm_eq_abs, sq_abs]; rfl
  simp only [Renyi.tapeMass, BDDRankOne.dualWeight, weight, ← Real.exp_sum, ← Finset.mul_sum, hn,
    Real.exp_le_exp]
  convert mul_le_mul_of_nonpos_left bound (neg_nonpos.mpr Real.pi_pos.le) using 1
  dsimp [a]
  ring

theorem normalizer_pos (D : E n ≃L[ℝ] E n) (R : ℝ) : 0 < normalizer D R :=
  (ENNReal.ofReal_pos.mpr (Real.exp_pos _)).trans_le (ENNReal.le_tsum (f := fun k => ENNReal.ofReal (weight D R k)) 0)

theorem normalizer_ne_top (D : E n ≃L[ℝ] E n) (R : ℝ) (hR : 0 < R) :
    normalizer D R ≠ ∞ := by
  have nn (k : IVec n) : 0 ≤ weight D R k := (Real.exp_pos _).le
  rw [normalizer, ← ENNReal.ofReal_tsum_of_nonneg nn (summable D R hR)]
  exact ENNReal.ofReal_ne_top

/-- Centered discrete Gaussian on the DGS lattice, in integer basis coordinates. -/
def law (D : E n ≃L[ℝ] E n) (R : ℝ) (hR : 0 < R) : PMF (IVec n) :=
  PMF.normalize (fun k => ENNReal.ofReal (weight D R k)) (normalizer_pos D R).ne'
    (normalizer_ne_top D R hR)

theorem law_apply (D : E n ≃L[ℝ] E n) (R : ℝ) (hR : 0 < R) (k : IVec n) :
    law D R hR k = ENNReal.ofReal (weight D R k) * (normalizer D R)⁻¹ := rfl

end
end Frodo.Security.Lattice.BDDDGSFiber

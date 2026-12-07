import SecurityProofs.Lattice.FiniteDecoder.Decoder

/-! Public integer scale bounds discharge the real-valued precision conditions.
The grid and number of adaptive rounds depend polynomially on these binary
length bounds, the dimension, sample count, and inverse distinguishing gap. -/
namespace Frodo.Security.Lattice.BDDApprox
open BDDBasisMetric BDDCovariance BDDWalk BDDDescent

/-- u bounds the negative binary logarithm of r*d/q, and L bounds the
binary logarithm of the norm of the adjoint times the promised radius. -/
theorem scale_bounds (q K L u : ℕ) [NeZero q] (D : E n ≃L[ℝ] E n) {r d : ℝ}
    (hr : 0<r) (hd : 0<d) (lo : 1/(2:ℝ)^u ≤ (r/q)*d)
    (hi : ‖D.toContinuousLinearMap.adjoint‖*d ≤ (2:ℝ)^L)
    (budget : 4*(u+L+4) ≤ K) :
    Real.exp (-((K:ℝ)/2)) ≤ (r/q)^2*(d/16)^2 ∧
    Real.exp (-((K:ℝ)/2)) ≤ (r/q)^2*(2*radiusAt (d/6) (L-1))^2 ∧
    ‖D.toContinuousLinearMap.adjoint‖*radiusAt (d/6) L < 1/2 := by
  let v := u+L+4
  have kp : (4:ℝ)*v ≤ K := by exact_mod_cast budget
  have ev : Real.exp (-((K:ℝ)/2)) ≤ (1/(2:ℝ)^v)^2 := by
    have ex := Real.exp_le_exp.mpr (show -((K:ℝ)/2) ≤ -(2*(v:ℝ)) by linarith only [kp])
    apply ex.trans
    rw [Real.exp_neg,show (2:ℝ)*(v:ℝ)=(v:ℝ)+(v:ℝ) by ring,Real.exp_add,←sq]
    have b : (2:ℝ)^v ≤ Real.exp (v:ℝ) := by
      simpa only [←Real.exp_nat_mul,mul_one] using pow_le_pow_left₀ (by norm_num : (0:ℝ)≤2)
        (show (2:ℝ)≤Real.exp 1 by linarith [Real.add_one_le_exp (1:ℝ)]) v
    simpa only [←inv_pow,one_div] using pow_le_pow_left₀ (inv_nonneg.mpr (Real.exp_pos _).le)
      ((inv_le_inv₀ (Real.exp_pos _) (by positivity)).mpr b) 2
  have vpow : (2:ℝ)^v = (2:ℝ)^u*(2:ℝ)^L*16 := by dsimp [v];rw [pow_add,pow_add];norm_num
  have oneL : 1≤(2:ℝ)^L := one_le_pow₀ (by norm_num)
  have floor : 1/(2:ℝ)^v ≤ ((r/q)*d)/((2:ℝ)^L*16) := by
    rw [vpow,show (1:ℝ)/(2^u*2^L*16) = (1/2^u)/(2^L*16) by ring]
    exact div_le_div_of_nonneg_right lo (by positivity)
  have zero : 0≤(r/q)*d := by positivity
  have reach : 1/(2:ℝ)^v ≤ (r/q)*(d/16) := floor.trans (by
    rw [←mul_div_assoc];apply div_le_div_of_nonneg_left zero (by norm_num) (by linarith only [oneL]))
  have p : (2:ℝ)^(L-1) ≤ (2:ℝ)^L := pow_le_pow_right₀ (by norm_num) (by omega)
  have reach' : 1/(2:ℝ)^v ≤ (r/q)*(2*radiusAt (d/6) (L-1)) := floor.trans (by
    rw [show (r/q)*(2*radiusAt (d/6) (L-1)) = ((r/q)*d)/((2:ℝ)^(L-1)*3) by
      unfold radiusAt;ring]
    apply div_le_div_of_nonneg_left zero (by positivity) (by linarith only [p,oneL]))
  refine ⟨ev.trans ?_,ev.trans ?_,?_⟩
  · simpa only [mul_pow] using pow_le_pow_left₀ (by positivity) reach 2
  · simpa only [mul_pow] using pow_le_pow_left₀ (by positivity) reach' 2
  · unfold radiusAt
    rw [show ‖D.toContinuousLinearMap.adjoint‖*(d/6/2^L) =
         (‖D.toContinuousLinearMap.adjoint‖*d)/(6*(2:ℝ)^L) by ring]
    apply lt_of_le_of_lt (div_le_div_of_nonneg_right hi (by positivity))
    rw [div_lt_iff₀ (by positivity)];linarith

/-- Fixed polynomial precision sufficient for a constant single-run
failure. H is an integer bound on twice the inverse LWE advantage. -/
def publicK (n m b L u H : ℕ) : ℕ :=
  64+2*(m+b)+gain n^2+36*n+4*(u+L+4)+H+4*sites n L

theorem public_error (n m b L u H : ℕ) : (sites n L:ℝ)/(publicK n m b L u H:ℝ)^4 ≤ 1/4 := by
  let K := publicK n m b L u H
  have k1 : 1≤K := by dsimp [K,publicK];omega
  have k : (1:ℝ) ≤ K := by exact_mod_cast k1
  have h : (4:ℝ)*(sites n L:ℝ) ≤ K := by exact_mod_cast (show 4*sites n L ≤ K by dsimp [K,publicK];omega)
  have k4 : (K:ℝ) ≤ (K:ℝ)^4 := by simpa using pow_le_pow_right₀ k (show 1≤4 by decide)
  change _/(K:ℝ)^4 ≤ _
  apply (div_le_iff₀ (by positivity)).mpr
  linarith

end Frodo.Security.Lattice.BDDApprox

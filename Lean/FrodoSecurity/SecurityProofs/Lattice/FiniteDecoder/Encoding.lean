import SecurityProofs.Lattice.FiniteDecoder.Resources

/-! The search schedule can be read from the binary encodings of a rational
basis, its dual, the radius, and the DGS width. No norm oracle is needed. -/
namespace Frodo.Security.Lattice.BDDApprox
open BDDBasisMetric BDDCovariance BDDWalk BDDDescent

private theorem rational_abs (h : Fits W x) : |(x:ℝ)| ≤ (2:ℝ)^W := by
  obtain ⟨a,b,hb,e,ha,_⟩ := h
  have absb : (1:ℤ) ≤ |b| := by
    rw [←Int.natCast_natAbs];exact_mod_cast Nat.one_le_iff_ne_zero.mpr (Int.natAbs_ne_zero.mpr hb)
  have absa : |a| ≤ (2:ℤ)^W := by rw [←Int.natCast_natAbs];exact_mod_cast ha
  rw [e,Rat.cast_div,Rat.cast_intCast,Rat.cast_intCast,abs_div]
  exact (div_le_self (abs_nonneg _) (by exact_mod_cast absb)).trans (by exact_mod_cast absa)

private theorem rational_low (h : Fits W x) (hp : 0<x) : 1/(2:ℝ)^W ≤ (x:ℝ) := by
  have pos : 0<(x:ℝ) := by exact_mod_cast hp
  have lo := rational_abs h.inv
  rw [Rat.cast_inv,abs_of_pos (inv_pos.mpr pos)] at lo
  rwa [one_div,inv_le_comm₀ (by positivity) pos] 

private theorem column_bound (U : E n →L[ℝ] E n) (W : ℕ)
    (h : ∀ i j, |U (EuclideanSpace.single j 1) i| ≤ (2:ℝ)^W) :
    ‖U‖ ≤ (n:ℝ)^2*2^W := by
  have repr (x : E n) : (∑ i,x i • EuclideanSpace.single i 1)=x := by
    simpa only [EuclideanSpace.basisFun_repr,EuclideanSpace.basisFun_apply] using (EuclideanSpace.basisFun (Fin n) ℝ).sum_repr x
  have column (j : Fin n) : ‖U (EuclideanSpace.single j 1)‖ ≤ (n:ℝ)*2^W := by
    let y := U (EuclideanSpace.single j 1)
    calc
      ‖y‖ = ‖∑ i,y i • EuclideanSpace.single i (1:ℝ)‖ := by rw [repr]
      _ ≤ ∑ i, ‖y i • EuclideanSpace.single i (1:ℝ)‖ := norm_sum_le _ _
      _ ≤ ∑ _ : Fin n, (2:ℝ)^W := Finset.sum_le_sum fun i _ => by
        simpa only [norm_smul,PiLp.norm_single,norm_one,mul_one,Real.norm_eq_abs] using h i j
      _ = _ := by simp
  apply U.opNorm_le_bound (by positivity)
  intro x
  have e := congrArg U (repr x)
  rw [map_sum] at e
  calc
    ‖U x‖ = ‖∑ j,x j • U (EuclideanSpace.single j 1)‖ := by simp only [map_smul] at e;rw [e]
    _ ≤ ∑ j, ‖x j • U (EuclideanSpace.single j 1)‖ := norm_sum_le _ _
    _ ≤ ∑ _ : Fin n, ‖x‖*((n:ℝ)*2^W) := Finset.sum_le_sum fun j _ => by
      rw [norm_smul];exact mul_le_mul (PiLp.norm_apply_le x j) (column j) (norm_nonneg _) (norm_nonneg _)
    _ = _ := by simp;ring

private theorem basis_column (M : MatQ n) (j : Fin n) :
    point (mulQ M (vecQ (Pi.single j 1))) = point (fun i => M i j) := by
  apply congrArg point;funext i;unfold mulQ vecQ;classical
  rw [Finset.sum_eq_single j] <;> simp_all [Pi.single_apply]

private theorem std_column (j : Fin n) : ints (Pi.single j 1) = EuclideanSpace.single j 1 := by
  ext i;by_cases h : i=j <;> simp [ints,coords,PiLp.single_apply,h]

def normScale (n W : ℕ) := 2*n+2*W

theorem encoded_scales (q W : ℕ) [NeZero q] (M : Bases n) {D : E n ≃L[ℝ] E n} (ok : Represents M D)
    (hq : q≤2^W) (matrix : ∀ i j,Fits W (M.dgs i j) ∧ Fits W (M.primal i j))
    {r d : ℚ} (hr : 0<r) (hd : 0<d) (rw : Fits W r) (dw : Fits W d) :
    1/(2:ℝ)^(3*W) ≤ ((r:ℝ)/q)*(d:ℝ) ∧
    ‖D.toContinuousLinearMap.adjoint‖*(d:ℝ) ≤ (2:ℝ)^normScale n W ∧
    max 1 ‖D.symm.toContinuousLinearMap‖*(r:ℝ) ≤ (2:ℝ)^normScale n W := by
  have dl (i j : Fin n) : |D.toContinuousLinearMap (EuclideanSpace.single j 1) i| ≤ (2:ℝ)^W := by
    rw [←std_column];change |D (ints (Pi.single j 1)) i| ≤ _
    rw [←ok.dgs,basis_column];exact rational_abs (matrix i j).1
  have ul (i j : Fin n) : |D.symm.toContinuousLinearMap.adjoint (EuclideanSpace.single j 1) i| ≤ (2:ℝ)^W := by
    rw [←std_column];change |freq D (Pi.single j 1) i| ≤ _
    rw [←ok.primal,basis_column];exact rational_abs (matrix i j).2
  have d1 := column_bound D.toContinuousLinearMap W dl
  have u1 := column_bound D.symm.toContinuousLinearMap.adjoint W ul
  rw [LinearIsometryEquiv.norm_map] at u1
  have posR : 0<(r:ℝ) := by exact_mod_cast hr
  have posD : 0<(d:ℝ) := by exact_mod_cast hd
  have posQ : 0<(q:ℝ) := by exact_mod_cast Nat.pos_of_ne_zero (NeZero.ne q)
  have rr := rational_abs rw;rw [abs_of_pos posR] at rr
  have dd := rational_abs dw;rw [abs_of_pos posD] at dd
  have n2 : (n:ℝ) ≤ (2:ℝ)^n := by exact_mod_cast (@Nat.lt_two_pow_self n).le
  have shape : (n:ℝ)^2*2^W ≤ (2:ℝ)^(2*n+W) := by
    rw [pow_add,show 2*n=n*2 by omega,pow_mul];gcongr
  have maxbound : max 1 ‖D.symm.toContinuousLinearMap‖≤(2:ℝ)^(2*n+W) :=
    max_le (one_le_pow₀ (by norm_num)) (u1.trans shape)
  have id : (2:ℝ)^(2*n+W)*(2:ℝ)^W=(2:ℝ)^normScale n W := by rw [←pow_add];congr 1;unfold normScale;omega
  refine ⟨?_,?_,(mul_le_mul maxbound rr posR.le (by positivity)).trans_eq id⟩
  · have l := mul_le_mul (rational_low rw hr) (rational_low dw hd) (by positivity) posR.le
    have c : (q:ℝ) ≤ (2:ℝ)^W := by exact_mod_cast hq
    calc
      1/(2:ℝ)^(3*W) = ((1/(2:ℝ)^W)*(1/(2:ℝ)^W))/(2:ℝ)^W := by rw [show 3*W=W*3 by omega,pow_mul];ring
      _ ≤ ((r:ℝ)*(d:ℝ))/(q:ℝ) := div_le_div₀ (by positivity) l posQ c
      _ = _ := by ring
  · rw [LinearIsometryEquiv.norm_map]
    exact (mul_le_mul (d1.trans shape) dd posD.le (by positivity)).trans_eq id

end Frodo.Security.Lattice.BDDApprox

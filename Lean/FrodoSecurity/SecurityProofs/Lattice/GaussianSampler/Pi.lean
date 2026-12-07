import Mathlib.Analysis.Real.Pi.Leibniz
import SecurityProofs.Classical.Figure5.GaussianRect

/-! An explicit upper approximation to π with a finite rational error
bound, used to enclose the standardized Gaussian density. -/
namespace Frodo.Security.Lattice.BDDFiniteGaussian
open Finset Filter Topology

def piTop (k : ℕ) : ℚ := 4*∑ i ∈ range (2*k+1),(-1:ℚ)^i/(2*i+1)

theorem piTop_bounds (k : ℕ) : Real.pi ≤ (piTop k:ℝ) ∧ (piTop k:ℝ) ≤ Real.pi + 4/(4*k+1) := by
  let f := fun i : ℕ => (2*(i:ℝ)+1)⁻¹
  have a : Antitone f := by intro i j h;dsimp [f];gcongr
  have conv : Tendsto (fun n => ∑ i ∈ range n, (-1:ℝ)^i * f i) atTop (𝓝 (Real.pi/4)) := by
    simpa only [f,←div_eq_mul_inv] using Real.tendsto_sum_pi_div_four
  have lo := Antitone.alternating_series_le_tendsto conv a k
  have hi := Antitone.tendsto_le_alternating_series conv a k
  have eq : (piTop k:ℝ) = 4*∑ i ∈ range (2*k+1),(-1:ℝ)^i*f i := by
    simp [piTop,f,div_eq_mul_inv]
  rw [eq]
  constructor
  · linarith
  · rw [sum_range_succ];simp only [f,Nat.cast_mul,Nat.cast_ofNat,Even.neg_one_pow (even_two_mul k),one_mul]
    rw [show (2:ℝ)*(2*k)+1=4*k+1 by ring,div_eq_mul_inv]
    linarith

open private Figure5GaussianRect.expLower_le from SecurityProofs.Classical.Figure5.GaussianRect

/-- The rational power bound (1-x/N)₊ᴺ differs from exp(-x) by at most x²/N. -/
theorem expLower_error {x : ℚ} (hx : 0≤x) (N : ℕ) :
    Real.exp (-(x:ℝ)) - (Figure5GaussianRect.expLower x N:ℝ) ≤ (x:ℝ)^2/(N+1) := by
  let n := N+1
  let t := (x:ℝ)/n
  let a := Real.exp (-t)
  let b := max 0 (1-t)
  have np : 0<(n:ℝ) := by dsimp [n];positivity
  have ht : 0≤t := by dsimp [t];positivity
  have a0 : 0≤a := (Real.exp_pos _).le
  have a1 : a≤1 := Real.exp_le_one_iff.mpr (neg_nonpos.mpr ht)
  have b0 : 0≤b := le_max_left _ _
  have b1 : b≤1 := max_le zero_le_one (sub_le_self _ ht)
  have one : a-b ≤ t^2 := by
    have P : 0<1+t := by linarith
    have inv : a ≤ (1+t)⁻¹ := by
      rw [show a=(Real.exp t)⁻¹ from Real.exp_neg t]
      exact inv_anti₀ P (by linarith [Real.add_one_le_exp t])
    have rat : (1+t)⁻¹ ≤ 1-t+t^2 := by
      rw [←one_div]; apply (div_le_iff₀ P).mpr
      nlinarith [mul_nonneg (sq_nonneg t) ht]
    have bot : 1-t≤b := le_max_right _ _
    linarith
  have many (k : ℕ) : a^k-b^k ≤ (k:ℝ)*t^2 := by
    induction k with
    | zero => simp
    | succ k ih =>
      rw [pow_succ,pow_succ,Nat.cast_succ]
      have x₁ := mul_le_mul_of_nonneg_left one (pow_nonneg a0 k)
      have x₂ := mul_le_mul_of_nonneg_right ih b0
      have x₃ := mul_le_mul_of_nonneg_right (pow_le_one₀ (n:=k) a0 a1) (sq_nonneg t)
      have x₄ := mul_le_mul_of_nonneg_left b1 (mul_nonneg (Nat.cast_nonneg k) (sq_nonneg t))
      nlinarith only [x₁,x₂,x₃,x₄]
  have id : a^n = Real.exp (-(x:ℝ)) := by
    rw [←Real.exp_nat_mul];congr 1;dsimp [t];field_simp
  have eq : b^n = (Figure5GaussianRect.expLower x N:ℝ) := by simp [Figure5GaussianRect.expLower,b,t,n]
  rw [←id,←eq];apply (many n).trans_eq
  dsimp [t,n];push_cast;field_simp

end Frodo.Security.Lattice.BDDFiniteGaussian

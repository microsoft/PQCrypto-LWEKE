import SecurityProofs.Lattice.FiniteDecoder.Clipped
import SecurityProofs.Lattice.GaussianSampler.Tuned
import SecurityProofs.Lattice.OracleWords

/-! The full-radius randomized decoder with a finite-word test at each DGS reply.
The bound is uniform over all adaptive choices of width and test center. -/
namespace Frodo.Security.Lattice.BDDOracleWords
open MeasureTheory BDDBasisMetric BDDCovariance BDDGridBudget BDDWalk BDDDescent BDDApprox BDDFiniteGaussian
open private BDDApprox.width_pos from SecurityProofs.Lattice.FiniteDecoder.Finite
noncomputable section

def wordLimit (n a K : ℕ) := BDDOracleWords.cutoff n (a+K^64) (K*32)

theorem cutoff_bits (n s t : ℕ) :
    BDDOracleWords.cutoff n s t < 2^(s+((Nat.log 2 (1+t+(3+2*s)*n))+1)) := by
  rw [BDDOracleWords.cutoff,pow_add]
  exact Nat.mul_lt_mul_of_pos_left (Nat.lt_pow_succ_log_self (by decide) _) (by positivity)

private theorem width_bound {K : ℕ} (hk : 1≤K) (i : Fin (count K+1)) :
    (multiplier K i:ℝ) ≤ (2:ℝ)^(K^64) := by
  have pk : (1:ℝ)≤K := by exact_mod_cast hk
  have kp : (0:ℝ)<K := zero_lt_one.trans_le pk
  have hi : (i.val:ℝ)≤(K:ℝ)^32 := by exact_mod_cast (Nat.le_of_lt_succ i.isLt : i.val≤K^32)
  have powbd : (K:ℝ)^32 ≤ (K:ℝ)^24*(K:ℝ)^64 := by
    rw [←pow_add]; exact pow_le_pow_right₀ pk (by decide)
  dsimp [multiplier]; push_cast
  apply pow_le_pow_left₀ (by positivity)
  have divbd := (div_le_one (by positivity : 0<(K:ℝ)^24*(K:ℝ)^64)).mpr (hi.trans powbd)
  linarith

private theorem allowance (K m : ℕ) (hk : 64≤K) (hm : m≤K) :
    (m:ℝ)*((2:ℝ)^(K*32))⁻¹ + tolerance (2*K)/4 ≤ tolerance K/4 := by
  have h64 : (64:ℝ)≤K := by exact_mod_cast hk
  have kp : (0:ℝ)<K := by linarith
  have ko : (1:ℝ)≤K := by linarith
  have mm : (m:ℝ)≤K := by exact_mod_cast hm
  have powbig : (K:ℝ)^32 ≤ (2:ℝ)^(K*32) := by
    rw [pow_mul]; exact pow_le_pow_left₀ kp.le (by exact_mod_cast (@Nat.lt_two_pow_self K).le) _
  have frac : (m:ℝ)*((2:ℝ)^(K*32))⁻¹ ≤ K*((K:ℝ)^32)⁻¹ :=
    mul_le_mul mm ((inv_le_inv₀ (by positivity) (by positivity)).mpr powbig) (by positivity) kp.le
  apply (add_le_add_left frac _).trans
  simp only [tolerance,Nat.cast_mul,Nat.cast_ofNat,mul_pow]
  have big : (8:ℝ)≤(K:ℝ)^7 := by
    exact (show (8:ℝ)≤64^7 by norm_num).trans (pow_le_pow_left₀ (by norm_num) h64 _)
  calc
    _ = (1/(K:ℝ)^7+1/(2^24*4))/(K:ℝ)^24 := by field_simp
    _ ≤ (1/4:ℝ)/(K:ℝ)^24 := by
      apply div_le_div_of_nonneg_right _ (by positivity)
      have small : 1/(K:ℝ)^7 ≤ 1/8 := div_le_div_of_nonneg_left (by norm_num) (by norm_num) big
      linarith
    _ = _ := by ring

theorem bounded_decoder (q n m b K L : ℕ) [NeZero q] (hq : 2≤q)
    (A : Set (BDDFairCoins.Bits b × Input q n m (ZMod q)))
    {C α r ξ ε d sepLength : ℝ} (hc : 1<C) (ha : 0<α) (hr : 0<r) (hξ : 0≤ξ)
    (wr : C*(q:ℝ)*ξ ≤ r) (he : 0≤ε) (he1 : ε<1) (D : E n ≃L[ℝ] E n)
    (smooth : SmoothingAt (lattice D) ξ ε) (z : IVec n) (target : E n) (hd : 0<d)
    (cap : ‖target-freq D z‖ ≤ d) (outer : d ≤ BDDOHCP.radius C α q r)
    (separation : ∀ w, w ≠ z → sepLength ≤ dist (freq D z) (freq D w)) (half : d<sepLength/2)
    (hK : 64≤K) (hm : 2*(m+b)≤K) (ec : ε≤1/(K:ℝ)^26)
    (warmFloor : Real.exp (-((K:ℝ)/2)) ≤ (r/q)^2*(d/16)^2)
    (finalFloor : Real.exp (-((K:ℝ)/2)) ≤ (r/q)^2*(2*radiusAt (d/6) (L-1))^2)
    (fine : ‖D.toContinuousLinearMap.adjoint‖*radiusAt (d/6) L < 1/2)
    (hn : 0<n) (budget : gain n ^ 2 ≤ K) (axis : 36*n ≤ K)
    (adv : 2/(K:ℝ) ≤ |BDDFairCoins.advantage q n m b α A|)
    (s : ℚ) (width : (s:ℝ)=α/C) (a : ℕ)
    (scale : max 1 ‖D.symm.toContinuousLinearMap‖*r ≤ (2:ℝ)^a) :
    let T := settings (2*K) q s
    let O := wordOracle q (m+b) K (wordLimit n a K) T D hr (α/C) (BDDFairCoins.tester q n m b A)
    (centers O d L target).real {ys | BDDFullRadius.answer D target d ys ≠ z} ≤ (sites n L:ℝ)/(K:ℝ)^4 := by
  intro T O
  have kp : 0<K := by omega
  have hs : 0<(s:ℝ) := width ▸ div_pos ha (zero_lt_one.trans hc)
  apply randomized_oracle_full q n m b K L hq A hc ha hr hξ wr he he1 D smooth z target hd cap outer separation half
    hK hm ec warmFloor finalFloor fine hn budget axis adv O
  apply word_bias q (m+b) K (wordLimit n a K) T D (e:=((2:ℝ)^(K*32))⁻¹) hr
  · exact div_pos ha (zero_lt_one.trans hc)
  · exact pow_pos (pow_pos (by omega : 0<2*K) _) _
  · intro i
    apply overflow
    rw [pow_add]
    have mx : 0≤max 1 ‖D.symm.toContinuousLinearMap‖*r := mul_nonneg (le_max_of_le_left (by norm_num)) hr.le
    have mpos : (0:ℝ)≤multiplier K i := (show (1:ℝ)≤multiplier K i by exact_mod_cast multiplier_ge K i).trans' (by norm_num)
    calc _ = (max 1 ‖D.symm.toContinuousLinearMap‖*r)*(multiplier K i:ℝ) := by ring
         _ ≤ _ := mul_le_mul scale (width_bound (by omega) i) mpos (by positivity)
  · rw [←width,mul_add]
    exact (add_le_add_right (tuned_quality q (m+b) (2*K) s (by exact_mod_cast hs) (by omega) (by omega) (by omega)) _).trans (allowance K (m+b) hK (by omega))

end
end Frodo.Security.Lattice.BDDOracleWords

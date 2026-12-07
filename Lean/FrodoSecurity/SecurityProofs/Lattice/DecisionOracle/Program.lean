import SecurityProofs.Lattice.DecisionOracle.Bits
import SecurityProofs.Lattice.DecisionOracle.Advantage
import SecurityProofs.Lattice.DecisionOracle.Decoder

/-! A single encoded BDD decoding run driven by a fresh opaque oracle.
One call accepts the ordinary m-row DLWE input and returns a measured bit. -/
namespace Frodo.Security.Lattice.BDDOpaque
open MeasureTheory BDDBasisMetric BDDCovariance BDDGridBudget BDDWalk BDDDescent BDDFiniteGaussian BDDApprox
open BDDOracleWords (wordLimit)
open scoped ENNReal
noncomputable section
set_option maxHeartbeats 550000

theorem binary_decoder (q n m L u H a : ℕ) [NeZero q] (hq : 2≤q) (hn : 0<n)
    (P : Input q n m (ZMod q) → PMF Bool)
    {C α ξ ε sepLength : ℝ} (hc : 1<C) (ha : 0<α) {r d : ℚ} (hr : 0<r) (hd : 0<d) (s : ℚ)
    (spos : 0<s) (up : (s:ℝ)≤α/C)
    (width : 1-(s:ℝ)/(α/C) ≤ 1/(8*(publicK n m 0 L u H:ℝ)^25)) (hξ : 0≤ξ) (wr : C*(q:ℝ)*ξ ≤ (r:ℝ)) (he : 0≤ε) (he1 : ε<1)
    (M : Bases n) (D : E n ≃L[ℝ] E n) (ok : Represents M D) (smooth : SmoothingAt (lattice D) ξ ε)
    (z : IVec n) (x : RationalPoint n) (cap : ‖point x-freq D z‖ ≤ (d:ℝ))
    (outer : (d:ℝ) ≤ BDDOHCP.radius C α q (r:ℝ))
    (separation : ∀ w, w ≠ z → sepLength ≤ dist (freq D z) (freq D w)) (half : (d:ℝ)<sepLength/2)
    (low : 1/(2:ℝ)^u ≤ ((r:ℝ)/q)*(d:ℝ))
    (hi : ‖D.toContinuousLinearMap.adjoint‖*(d:ℝ) ≤ (2:ℝ)^L)
    (scale : max 1 ‖D.symm.toContinuousLinearMap‖*(r:ℝ) ≤ (2:ℝ)^a)
    (hH : 0<H) (adv : 1/(H:ℝ) ≤ |advantage q n m α P|)
    (ec : ε ≤ 1/(publicK n m 0 L u H:ℝ)^26) :
    let K := publicK n m 0 L u H
    let T := settings (2*K) q s
    let O := rationalOracle q m K (wordLimit n a K) T M D hr s P
    (centersQ O d L x).real {ys | answerQ M x d ys ≠ z} ≤ 1/4 := by
  intro K T O
  have k64 : 64≤K := by dsimp [K,publicK];omega
  have kH : H≤K := by dsimp [K,publicK];omega
  have rpos : 0<(r:ℝ) := by exact_mod_cast hr
  have dpos : 0<(d:ℝ) := by exact_mod_cast hd
  have gainK : gain n^2 ≤ K := by dsimp [K,publicK];omega
  have arg := scale_bounds q K L u D rpos dpos low hi (by dsimp [K,publicK];omega)
  let U := realOracle q m K (wordLimit n a K) T D rpos (s:ℝ) P
  have sim (y : RationalPoint n) (i) : O y i=U (point y) i := rational_real q m K _ T M ok hr s P y i
  rw [rational_failure (by omega : 0<K) M ok O U sim x hd.le L z]
  apply (BDDOpaque.full_radius q n m K L (tables P) hc ha rpos hξ wr he he1 D smooth z (point x)
    dpos cap outer separation half k64 (by dsimp [K,publicK];omega) ec arg.1 arg.2.1 arg.2.2 hn gainK
    (by dsimp [K,publicK];omega) _ U _).trans (public_error n m 0 L u H)
  · rw [show signal q n m (tables P) α - baseline q n m (tables P) = advantage q n m α P from (advantage_mean q n m α P).symm]
    exact (one_div_le_one_div_of_le (by exact_mod_cast hH) (by exact_mod_cast kH)).trans adv
  · exact accuracy q n m K a (by omega) k64 (by dsimp [K,publicK];omega) hc ha rpos hξ wr he he1 D smooth z ec s spos up width scale P

end
end Frodo.Security.Lattice.BDDOpaque

import SecurityProofs.Lattice.FiniteDecoder.Program
import SecurityProofs.Lattice.FiniteDecoder.Scales
import SecurityProofs.Lattice.BoundedWords

/-! An end-to-end rational decoder, fixed integer search budgets, a
bounded-word DGS interface and a concrete sampler for the scalar Gaussian. -/
namespace Frodo.Security.Lattice.BDDApprox
open MeasureTheory BDDBasisMetric BDDCovariance BDDWalk BDDDescent BDDFullRadius BDDFiniteGaussian
open BDDOracleWords (wordLimit)

def runTest (q n m b : ℕ) [NeZero q] (dec : BDDFairCoins.Bits b × Input q n m (ZMod q) → Bool)
    (u : Input q n (m+b) (ZMod q)) : Bool :=
  let parts := BDDRandomRows.split q n m b u
  match BDDFairCoins.blocks q n b parts.1 with
  | .inl (_,bits) => dec (bits,parts.2)
  | .inr _ => false

theorem test_event (q n m b : ℕ) [NeZero q] (dec : BDDFairCoins.Bits b × Input q n m (ZMod q) → Bool) :
    {u | runTest q n m b dec u=true} = BDDFairCoins.tester q n m b {u | dec u=true} := by
  ext u;unfold BDDFairCoins.tester BDDFairCoins.event runTest
  cases h : BDDFairCoins.blocks q n b (BDDRandomRows.split q n m b u).1 <;>
    simp [Set.mem_preimage,h,BDDFairCoins.blockAccepts] <;> rfl

noncomputable section

/-- With the fixed polynomial search schedule, one independent decoding run
returns the unique promised lattice point with probability at least 3/4. -/
theorem rational_decoder (q n m b L u H a : ℕ) [NeZero q] (hq : 2≤q) (hn : 0<n)
    (dec : BDDFairCoins.Bits b × Input q n m (ZMod q) → Bool)
    {C α ξ ε sepLength : ℝ} (hc : 1<C) (ha : 0<α) {r d : ℚ} (hr : 0<r) (hd : 0<d) (s : ℚ)
    (width : (s:ℝ)=α/C) (hξ : 0≤ξ) (wr : C*(q:ℝ)*ξ ≤ (r:ℝ)) (he : 0≤ε) (he1 : ε<1)
    (M : Bases n) (D : E n ≃L[ℝ] E n) (ok : Represents M D) (smooth : SmoothingAt (lattice D) ξ ε)
    (z : IVec n) (x : RationalPoint n) (cap : ‖point x-freq D z‖ ≤ (d:ℝ))
    (outer : (d:ℝ) ≤ BDDOHCP.radius C α q (r:ℝ))
    (separation : ∀ w, w ≠ z → sepLength ≤ dist (freq D z) (freq D w)) (half : (d:ℝ)<sepLength/2)
    (low : 1/(2:ℝ)^u ≤ ((r:ℝ)/q)*(d:ℝ))
    (hi : ‖D.toContinuousLinearMap.adjoint‖*(d:ℝ) ≤ (2:ℝ)^L)
    (scale : max 1 ‖D.symm.toContinuousLinearMap‖*(r:ℝ) ≤ (2:ℝ)^a)
    (hH : 0<H) (adv : 2/(H:ℝ) ≤ |BDDFairCoins.advantage q n m b α {u | dec u=true}|)
    (ec : ε ≤ 1/(publicK n m b L u H:ℝ)^26) :
    let K := publicK n m b L u H
    let T := settings (2*K) q s
    let P := oracleQ q (m+b) K (wordLimit n a K) T M D hr s (runTest q n m b dec)
    (centersQ P d L x).real {ys | answerQ M x d ys ≠ z} ≤ 1/4 := by
  intro K T P
  have k64 : 64≤K := by dsimp [K,publicK];omega
  have kH : H≤K := by dsimp [K,publicK];omega
  have rpos : 0<(r:ℝ) := by exact_mod_cast hr
  have dpos : 0<(d:ℝ) := by exact_mod_cast hd
  have gainK : gain n^2 ≤ K := by dsimp [K,publicK];omega
  have arg := scale_bounds q K L u D rpos dpos low hi (by dsimp [K,publicK];omega)
  let A := BDDFairCoins.tester q n m b {u | dec u=true}
  let O := wordOracle q (m+b) K (wordLimit n a K) T D rpos (α/C) A
  have sim (y : RationalPoint n) (i) : P y i=O (point y) i := by
    dsimp only [P,O,A];rw [←width,←test_event]
    apply oracleQ_correct q (m+b) K _ T M ok hr
  rw [rational_failure (by omega : 0<K) M ok P O sim x hd.le L z]
  apply (BDDOracleWords.bounded_decoder q n m b K L hq {u | dec u=true} hc ha rpos hξ wr he he1 D smooth z
    (point x) dpos cap outer separation half k64 (by dsimp [K,publicK];omega) ec arg.1 arg.2.1 arg.2.2 hn gainK
    (by dsimp [K,publicK];omega) _ s width a scale).trans (public_error n m b L u H)
  exact (div_le_div_of_nonneg_left (by norm_num) (by exact_mod_cast hH) (by exact_mod_cast kH)).trans adv

end
end Frodo.Security.Lattice.BDDApprox

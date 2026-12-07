import SecurityProofs.Lattice.ClosedDecoder
import SecurityProofs.Lattice.DecisionOracle.Resources

/-! Full closed-radius decoding from a decision-LWE oracle that returns a
fresh sampled bit on each call. The decoder takes a rational squared
radius, computes all public shifts, and checks candidates by exact
rational arithmetic, including targets at the promised distance. -/
namespace Frodo.Security.Lattice.BDDOpaque
open MeasureTheory BDDBasisMetric BDDCovariance BDDGridBudget BDDWalk BDDDescent BDDDirection
open BDDFullRadius BDDApprox BDDFiniteGaussian
open BDDClosedRadius (innerRadius upper samples seeds grid outer_risk seedCount)
open BDDOracleWords (wordLimit)
open WordSampler (setupPolynomial)
open scoped ENNReal
noncomputable section
set_option maxHeartbeats 750000

/-- The target may attain the full radius, even when only its square is
rational. The public decoder uses the same number of shift points, decision
query slots, DGS draws, and fair bits for every possible oracle. The oracle
supplies its own fresh decision bit at each formed input. -/
theorem certified_closed_decoder (q n m L u H a Q t : ℕ) [NeZero q]
    (hq : 2≤q) (hn : 0<n) (qword : q≤2^Q)
    (dec : Input q n m (ZMod q) → PMF Bool)
    {C α ξ ε R sepLength : ℝ} (hc : 1<C) (ha : 0<α) {r S : ℚ} (hr : 0<r)
    (rad : (S:ℝ)=R^2) (pos : 0<R) (outer : R≤BDDOHCP.radius C α q (r:ℝ))
    (s : ℚ) (spos : 0<s) (up : (s:ℝ)≤α/C)
    (width : 1-(s:ℝ)/(α/C) ≤ 1/(8*(publicK n m 0 L u H:ℝ)^25))
    (hξ : 0≤ξ) (wr : C*(q:ℝ)*ξ ≤ (r:ℝ)) (he : 0≤ε) (he1 : ε<1)
    (M : Bases n) (D : E n ≃L[ℝ] E n) (ok : Represents M D) (smooth : SmoothingAt (lattice D) ξ ε)
    (z : IVec n) (x : RationalPoint n) (cap : ‖point x-freq D z‖≤R)
    (separation : ∀w,w≠z → sepLength≤dist (freq D z) (freq D w)) (half : R<sepLength/2)
    (low : 1/(2:ℝ)^u ≤ ((r:ℝ)/q)*(innerRadius n S:ℝ))
    (hi : ‖D.toContinuousLinearMap.adjoint‖*R≤(2:ℝ)^L)
    (scale : max 1 ‖D.symm.toContinuousLinearMap‖*(r:ℝ) ≤ (2:ℝ)^a)
    (hH : 0<H) (adv : 1/(H:ℝ) ≤ |BDDOpaque.advantage q n m α dec|)
    (ec : ε ≤ 1/(publicK n m 0 L u H:ℝ)^26) :
    let K := publicK n m 0 L u H
    let T := settings (2*K) q s
    let P := BDDOpaque.compiledOracle q m K (wordLimit n a K) T M D hr s dec
    (samples P S L t x).real {ys | BDDClosedRadius.decode M x S ys≠z} ≤ (1/4:ℝ)^t ∧
    Fintype.card (Seeds n × (Fin t × BDDApprox.Calls n K L))=(2*n+1)*(t*queryTotal n K L) ∧
    Fintype.card (Seeds n × (Fin t × DGSDraws n K L m))=(2*n+1)*(t*(queryTotal n K L*m)) ∧
    Fintype.card (Seeds n × (Fin t × FairBits q n K L m T)) ≤
      (2*n+1)*(t*(queryTotal n K L*(Q*n+1+K*32+m*(192*bits (2*K)+1+(bits s.num.natAbs+bits q+bits s.den+1))))) ∧
    (WordSampler.Binary.bitTable T.bins T.piSteps T.order T.coinBits T.radius).2 ≤ 32*setupPolynomial (2*K) ∧
    WordSampler.Binary.drawBudget T.radius T.coinBits T.extraBits ≤
      WordSampler.Binary.onlinePolynomial (2*K) (bits s.num.natAbs+bits q+bits s.den+1) := by
  intro K T P
  obtain ⟨hd,dR,_,_⟩ := grid hn rad pos
  obtain ⟨i,near⟩ := seeds z x hn rad pos cap
  let d := innerRadius n S
  let xi := seedQ x (upper n S)
  let ν := fun i : Seeds n => centersQ P d L (xi i)
  let μ := fun i : Seeds n => Measure.pi (fun _ : Fin t => ν i)
  haveI (j : Seeds n) : IsProbabilityMeasure (ν j) := by dsimp only [ν,centersQ];infer_instance
  haveI (j : Seeds n) : IsProbabilityMeasure (μ j) := by dsimp only [μ];infer_instance
  obtain ⟨risk,dgs,fair,prep,draw⟩ := BDDOpaque.certified_decoder q n m L u H a Q t hq hn qword dec hc ha hr hd s spos up width
    hξ wr he he1 M D ok smooth z (xi i) near (dR.trans outer) separation (dR.trans_lt half) low
    ((mul_le_mul_of_nonneg_left dR (norm_nonneg _)).trans hi) scale hH adv ec
  refine ⟨outer_risk M ok z x rad pos cap separation half μ (fun j ys => repeatQ M (xi j) d ys) i risk,?_,?_,?_,prep,draw⟩
  · rw [Fintype.card_prod,seedCount,Fintype.card_prod,Fintype.card_fin,BDDApprox.call_count];rfl
  · rw [Fintype.card_prod,seedCount,dgs]
  · rw [Fintype.card_prod,seedCount]
    exact Nat.mul_le_mul_left _ fair

end
end Frodo.Security.Lattice.BDDOpaque

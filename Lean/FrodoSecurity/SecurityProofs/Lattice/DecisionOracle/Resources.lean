import SecurityProofs.Lattice.DecisionOracle.Compiled
import SecurityProofs.Lattice.DecisionOracle.Program

/-! Finite-coin opaque-oracle decoder, including amplification, DGS calls,
public coin counts, scalar table setup, and online binary sampling. -/
namespace Frodo.Security.Lattice.BDDOpaque
open MeasureTheory BDDBasisMetric BDDCovariance BDDGridBudget BDDWalk BDDDescent BDDFiniteGaussian BDDApprox
open BDDOracleWords (wordLimit)
open WordSampler (setupPolynomial)

/-- Number of public query slots across t runs. Rejected slots skip the
decision oracle. The row-count certificate uses the actual metered builder. -/
theorem submission_budget (q n m K L t G B : ℕ) (M : Bases n) (s : ℚ)
    (ys : Fin t × Calls n K L → RationalPoint n)
    (tapes : Fin t × Calls n K L → IntTapes q n m) :
    Fintype.card (Fin t × Calls n K L)=t*queryTotal n K L ∧
    ∑ i, (request q G B M (ys i) s (tapes i)).2 ≤
      (t*queryTotal n K L)*(m*(4*n^2+3*n+7)) := by
  have size : Fintype.card (Fin t × Calls n K L)=t*queryTotal n K L := by
    rw [Fintype.card_prod,Fintype.card_fin,call_count]; rfl
  refine ⟨size,(Finset.sum_le_sum (fun i _ => request_cost q G B M (ys i) s (tapes i))).trans_eq ?_⟩
  simp only [Finset.sum_const,Finset.card_univ,size,smul_eq_mul]

/-- Independent decoding and checking gives failure at most 4⁻ᵗ. The
counts cover the public decoder and its DGS requests. The opaque oracle
uses its own randomness to answer each successfully formed input. -/
theorem certified_decoder (q n m L u H a Q t : ℕ) [NeZero q] (hq : 2≤q) (hn : 0<n) (qword : q≤2^Q)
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
    (hH : 0<H) (adv : 1/(H:ℝ) ≤ |BDDOpaque.advantage q n m α P|)
    (ec : ε ≤ 1/(publicK n m 0 L u H:ℝ)^26) :
    let K := publicK n m 0 L u H
    let T := settings (2*K) q s
    let O := BDDOpaque.compiledOracle q m K (wordLimit n a K) T M D hr s P
    let μ := centersQ O d L x
    (Measure.pi (fun _ : Fin t => μ)).real {ys | repeatQ M x d ys ≠ z} ≤ (1/4:ℝ)^t ∧
    Fintype.card (Fin t × DGSDraws n K L m)=t*(queryTotal n K L*m) ∧
    Fintype.card (Fin t × FairBits q n K L m T) ≤ t*(queryTotal n K L*(Q*n+1+K*32+
      m*(192*bits (2*K)+1+(bits s.num.natAbs+bits q+bits s.den+1)))) ∧
    (WordSampler.Binary.bitTable T.bins T.piSteps T.order T.coinBits T.radius).2 ≤ 32*setupPolynomial (2*K) ∧
    WordSampler.Binary.drawBudget T.radius T.coinBits T.extraBits ≤
      WordSampler.Binary.onlinePolynomial (2*K) (bits s.num.natAbs+bits q+bits s.den+1) := by
  intro K T O μ
  have kp : 1≤K := by dsimp [K,publicK];omega
  have res := schedule q n m 0 L K Q qword kp s spos
  have single := BDDOpaque.binary_decoder q n m L u H a hq hn P hc ha hr hd s spos up width hξ wr he he1 M D ok smooth
    z x cap outer separation half low hi scale hH adv ec
  haveI prob : IsProbabilityMeasure μ := by dsimp only [μ,centersQ];infer_instance
  have once : μ.real {ys | answerQ M x d ys ≠ z} ≤ 1/4 := by
    dsimp only [μ,O]
    rw [BDDOpaque.compiled_oracle _ _ _ _ T (pow_pos (pow_pos (by omega : 0<2*K) _) _)]
    exact single
  refine ⟨amplifyQ M ok x hd.le z cap ?_ μ once t,?_,?_,
    (WordSampler.Binary.tuned_binary_table (2*K) q s (by omega)).2,
    WordSampler.Binary.tuned_draw_cost (2*K) q s (by omega) spos⟩
  · intro w yes;by_contra ne
    have dd := dist_triangle (freq D z) (point x) (freq D w)
    rw [dist_comm (freq D z) (point x),dist_eq_norm (point x) (freq D z),dist_eq_norm (point x) (freq D w)] at dd
    linarith only [yes,cap,dd,separation w ne,half]
  · rw [Fintype.card_prod,Fintype.card_fin,dgs_count]
  · rw [Fintype.card_prod,Fintype.card_fin];exact Nat.mul_le_mul_left _ res.2.1

end Frodo.Security.Lattice.BDDOpaque

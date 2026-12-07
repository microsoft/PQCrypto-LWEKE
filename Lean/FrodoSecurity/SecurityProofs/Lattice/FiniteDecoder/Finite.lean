import SecurityProofs.Lattice.FiniteDecoder.Widths
import SecurityProofs.Lattice.GaussianSampler.Batch
import SecurityProofs.Lattice.FairCoins

/-! Full-radius BDD using bounded-coin rational Gaussian sampling, rational
DGS width multipliers, and independent uniform masks. -/
namespace Frodo.Security.Lattice.BDDApprox
open MeasureTheory BDDBasisMetric BDDCovariance BDDGridBudget BDDWalk BDDDescent BDDFiniteGaussian
open scoped Classical ENNReal
open private BDDFairCoins.nonnegative from SecurityProofs.Lattice.FairCoins
noncomputable section

structure NoiseTable where
  bins : ℕ
  piSteps : ℕ
  order : ℕ
  radius : ℕ
  coinBits : ℕ
  extraBits : ℕ

def discretization (T : NoiseTable) := T.bins*2^T.extraBits

def rowError (T : NoiseTable) (q : ℕ) (s : ℝ) : ℝ :=
  (deficit T.bins T.piSteps T.order T.radius T.coinBits:ℝ) +
    (1+BDDRankOne.dualTail ((s*q)^2))*(2*(q*(s/discretization T)))

private theorem width_pos {r : ℝ} (hr : 0<r) (K : ℕ) (i : Fin (count K+1)) :
    0<(multiplier K i:ℝ)*r :=
  mul_pos (zero_lt_one.trans_le (show (1:ℝ)≤(multiplier K i:ℝ) by exact_mod_cast multiplier_ge K i)) hr

private instance integerProb (q m : ℕ) [NeZero q] (D : E n ≃L[ℝ] E n) {R : ℝ} (hR : 0<R) (P : PMF ℤ) :
    IsProbabilityMeasure (integerLaw q m D hR P) := by
  unfold integerLaw
  let ν := (BDDDGSFiber.law D R hR).toMeasure.prod P.toMeasure
  haveI : IsProbabilityMeasure ν := inferInstanceAs (IsProbabilityMeasure ((BDDDGSFiber.law D R hR).toMeasure.prod P.toMeasure))
  letI each : ∀ _ : Fin m, IsProbabilityMeasure ν := fun _ => inferInstance
  letI ppi : IsProbabilityMeasure (Measure.pi (fun _ : Fin m => ν)) := inferInstance
  change IsProbabilityMeasure ((uniformLaw (BDDActualRows.Row q n)).prod (Measure.pi (fun _ : Fin m => ν)))
  exact @Measure.prod.instIsProbabilityMeasure _ _ _ _ _ _ (uniformLaw_isProbability _) ppi

def finiteOracle (q m K : ℕ) [NeZero q] (T : NoiseTable) (D : E n ≃L[ℝ] E n) {r : ℝ} (hr : 0<r) (s : ℝ)
    (A : Set (Input q n m (ZMod q))) : Oracle n K := fun y i =>
  let P := coins T.bins T.piSteps T.order T.radius T.coinBits T.extraBits
  let law := integerLaw q m D (width_pos hr K i) P
  haveI : IsProbabilityMeasure law := by dsimp only [law]; infer_instance
  law.toPMF.map fun t => decide (outputs q (discretization T) D y s t ∈ A)

theorem finite_bias (q m K : ℕ) [NeZero q] (T : NoiseTable) (D : E n ≃L[ℝ] E n) {r s : ℝ} (hr : 0<r)
    (hs : 0<s) (A : Set (Input q n m (ZMod q))) (pos : 0<T.bins)
    (quality : m*rowError T q s ≤ tolerance K/4) :
    AtRationalWidths q m K D hr s A (finiteOracle q m K T D hr s A) := by
  intro y i
  let Q := integerLaw q m D (width_pos hr K i) (coins T.bins T.piSteps T.order T.radius T.coinBits T.extraBits)
  let f := fun t => decide (outputs q (discretization T) D y s t ∈ A)
  have eq : f ⁻¹' {true} = outputs q (discretization T) D y s ⁻¹' A := by ext t; simp [f]
  haveI : IsProbabilityMeasure Q := by dsimp only [Q]; infer_instance
  change |(Q.toPMF.map f).toMeasure.real {true}-_| ≤ _
  unfold Measure.real
  rw [PMF.toMeasure_map_apply _ _ _ Measurable.of_discrete (measurableSet_singleton _),Measure.toPMF_toMeasure,eq]
  exact (finite_decision q m T.bins T.piSteps T.order T.radius T.coinBits T.extraBits pos D y
    (width_pos hr K i) hs A).trans quality

theorem randomized_oracle_full (q n m b K L : ℕ) [NeZero q] (hq : 2≤q)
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
    (O : Oracle n K) (ok : AtRationalWidths q (m+b) K D hr (α/C) (BDDFairCoins.tester q n m b A) O) :
    (centers O d L target).real {ys | BDDFullRadius.answer D target d ys ≠ z} ≤ (sites n L:ℝ)/(K:ℝ)^4 := by
  refine full_radius q n (m+b) K L (BDDFairCoins.tester q n m b A) hc ha hr hξ wr he he1 D smooth z target hd cap outer separation half hK hm ec
    warmFloor finalFloor fine hn budget axis ?_ O ?_
  · rw [BDDFairCoins.randomized_gap,abs_mul,abs_of_nonneg (BDDFairCoins.nonnegative q n b)]
    have g := mul_le_mul (BDDFairCoins.half hq hn b) adv (by positivity) (BDDFairCoins.nonnegative q n b)
    apply le_trans _ g
    ring_nf; rfl
  · exact accurate_rational q n (m+b) K _ hc ha hr hξ wr he he1 D smooth z hK (by omega) ec O
      ok

/-- The LWE test may use an arbitrary known b-bit random tape. The independent
last b design rows materialize this tape. Each decision now needs m+b DGS
samples and (m+b) independent bounded-coin scalar noises. -/
theorem randomized_full (q n m b K L : ℕ) [NeZero q] (hq : 2≤q)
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
    (T : NoiseTable) (pos : 0<T.bins) (quality : (m+b:ℕ)*rowError T q (α/C) ≤ tolerance K/4) :
    let O := finiteOracle q (m+b) K T D hr (α/C) (BDDFairCoins.tester q n m b A)
    (centers O d L target).real {ys | BDDFullRadius.answer D target d ys ≠ z} ≤ (sites n L:ℝ)/(K:ℝ)^4 := by
  intro O
  exact randomized_oracle_full q n m b K L hq A hc ha hr hξ wr he he1 D smooth z target hd cap outer separation half
    hK hm ec warmFloor finalFloor fine hn budget axis adv O
    (finite_bias _ _ _ T D hr (div_pos ha (zero_lt_one.trans hc)) _ pos quality)

end
end Frodo.Security.Lattice.BDDApprox

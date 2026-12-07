import SecurityProofs.Lattice.DecisionOracle.Law

/-! Data sent to a fresh opaque DLWE oracle on each successful sample.
The product distribution on hypothetical answer tables only occurs in proofs. -/
namespace Frodo.Security.Lattice.BDDOpaque
open MeasureTheory BDDBasisMetric BDDGridBudget BDDApprox BDDFiniteGaussian BDDCovariance BDDGrid
open scoped ENNReal Classical
noncomputable section
set_option maxHeartbeats 450000

def maskInput (q n w : ℕ) [NeZero q] {X S : Type*} (emit : Mask q n × X → Option S)
    (t : Fin (2^w) × X) : Option S := (drawMask q n w t.1).bind fun a => emit (a,t.2)

def maskedCall (q n w : ℕ) [NeZero q] {X S : Type*} [MeasurableSpace X] [Countable X] [MeasurableSingletonClass X]
    (μ : Measure X) [IsProbabilityMeasure μ] (emit : Mask q n × X → Option S) (D : S→PMF Bool) : PMF Bool :=
  call ((uniformLaw (Fin (2^w))).prod μ).toPMF (maskInput q n w emit) D

theorem masked_mixture (q n w : ℕ) [NeZero q] {X S : Type*} [Fintype S] [MeasurableSpace X] [Countable X] [MeasurableSingletonClass X]
    (μ : Measure X) [IsProbabilityMeasure μ] (emit : Mask q n × X → Option S) (D : S→PMF Bool) :
    maskedCall q n w μ emit D = (tables D).bind fun f => binaryBit q n w μ (observed emit f) := by
  rw [maskedCall,call_as_mixture]
  apply congrArg ((tables D).bind)
  funext f
  apply congrArg (fun g => ((uniformLaw (Fin (2^w))).prod μ).toPMF.map g)
  funext t
  cases h : drawMask q n w t.1 <;> simp [maskInput,observed,withMask,h]

def realOracle (q m K B : ℕ) [NeZero q] (T : NoiseTable) (D : E n ≃L[ℝ] E n) {r : ℝ}
    (hr : 0<r) (s : ℝ) (P : Input q n m (ZMod q) → PMF Bool) : Oracle n K := fun y i =>
  let coins' := coins T.bins T.piSteps T.order T.radius T.coinBits T.extraBits
  maskedCall q n (maskWidth q n (K*32)) (localRows m D (mul_pos (zero_lt_one.trans_le (show (1:ℝ)≤(multiplier K i:ℝ) by exact_mod_cast multiplier_ge K i)) hr) coins') (fun t =>
    if safeRows B t then some (outputs q (discretization T) D y s t) else none) P

def rationalOracle (q m K B : ℕ) [NeZero q] (T : NoiseTable) (M : Bases n) (D : E n ≃L[ℝ] E n)
    {r : ℚ} (hr : 0<r) (s : ℚ) (P : Input q n m (ZMod q) → PMF Bool) : ROracle n K := fun y i =>
  let coins' := coins T.bins T.piSteps T.order T.radius T.coinBits T.extraBits
  let R := multiplier K i*r
  have pos : 0<(R:ℝ) := by exact_mod_cast mul_pos (zero_lt_one.trans_le (multiplier_ge K i)) hr
  maskedCall q n (maskWidth q n (K*32)) (localRows m D pos coins') (fun t =>
    if safeRows B t then some (renderQ q (discretization T) M y s t) else none) P

theorem real_mixture (q m K B : ℕ) [NeZero q] (T : NoiseTable) (D : E n ≃L[ℝ] E n) {r : ℝ}
    (hr : 0<r) (s : ℝ) (P : Input q n m (ZMod q) → PMF Bool) (y : E n) (i) :
    realOracle q m K B T D hr s P y i =
      (tables P).bind fun f => bitOracle q m K B T D hr s (accept f) y i := by
  unfold realOracle bitOracle
  dsimp only
  rw [masked_mixture]
  congr 1;funext f
  congr 1;funext t
  by_cases h : safeRows B t=true <;> simp [observed,h,accept]
  have same (b : Bool) (d : Decidable (b = true)) : b = @decide (b = true) d := by
    rw [show d = instDecidableEqBool b true from Subsingleton.elim _ _]
    cases b <;> rfl
  exact same _ _

theorem rational_mixture (q m K B : ℕ) [NeZero q] (T : NoiseTable) (M : Bases n) (D : E n ≃L[ℝ] E n)
    {r : ℚ} (hr : 0<r) (s : ℚ) (P : Input q n m (ZMod q) → PMF Bool) (y : RationalPoint n) (i) :
    rationalOracle q m K B T M D hr s P y i =
      (tables P).bind fun f => bitOracleQ q m K B T M D hr s f y i := by
  unfold rationalOracle bitOracleQ
  dsimp only
  rw [masked_mixture]
  congr 1;funext f
  congr 1;funext t
  by_cases h : safeRows B t=true <;> simp [observed,h,wordBit]

theorem rational_real (q m K B : ℕ) [NeZero q] (T : NoiseTable) (M : Bases n) {D : E n ≃L[ℝ] E n}
    (ok : Represents M D) {r : ℚ} (hr : 0<r) (s : ℚ) (P : Input q n m (ZMod q) → PMF Bool) (y : RationalPoint n) (i) :
    rationalOracle q m K B T M D hr s P y i =
      realOracle q m K B T D (by exact_mod_cast hr : 0<(r:ℝ)) (s:ℝ) P (point y) i := by
  rw [rational_mixture,real_mixture]
  congr 1;funext f
  exact bitOracleQ_correct q m K B T M ok hr s f y i

theorem accuracy (q n m K a : ℕ) [NeZero q] (hq : 0<q) (hK : 64≤K) (hm : m≤K)
    {C α r ξ ε : ℝ} (hc : 1<C) (ha : 0<α) (hr : 0<r) (hξ : 0≤ξ) (wr : C*(q:ℝ)*ξ ≤ r)
    (he : 0≤ε) (he1 : ε<1) (D : E n ≃L[ℝ] E n) (smooth : SmoothingAt (lattice D) ξ ε) (z : IVec n)
    (ec : ε ≤ 1/(K:ℝ)^26) (s : ℚ) (hs : 0<s) (up : (s:ℝ)≤α/C)
    (width : 1-(s:ℝ)/(α/C) ≤ 1/(8*(K:ℝ)^25)) (scale : max 1 ‖D.symm.toContinuousLinearMap‖*r ≤ (2:ℝ)^a)
    (P : Input q n m (ZMod q)→PMF Bool) :
    let T := settings (2*K) q s
    let O := realOracle q m K (BDDOracleWords.wordLimit n a K) T D hr (s:ℝ) P
    ∀ x : E n, ‖x‖ ≤ BDDOHCP.radius C α q r → ∀ i,
      |(O (freq D z+x) i).toMeasure.real {true} - mean (tables P) (fun f =>
        BDDCompare.trace q m D hr (α/C) (freq D z+x) (accept f) (times (count K) (step K) i))| ≤ tolerance K/2 := by
  intro T O x near i
  dsimp only [O]
  rw [real_mixture,probability_bind]
  apply mean_gap
  intro f
  exact accurate_rational q n m K (accept f) hc ha hr hξ wr he he1 D smooth z hK hm ec _
    (binary_accuracy q m K a hq hK hm D hr s hs up width scale (accept f)) x near i

end
end Frodo.Security.Lattice.BDDOpaque

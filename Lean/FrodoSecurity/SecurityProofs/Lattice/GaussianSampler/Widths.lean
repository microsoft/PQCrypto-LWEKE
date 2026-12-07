import SecurityProofs.Lattice.GaussianSampler.Integer

/-! A rational approximation to the scalar width suffices even when the
ideal paper parameters are real. The required relative input precision is
polynomially bounded. -/
namespace Frodo.Security.Lattice.BDDFiniteGaussian
open MeasureTheory ProbabilityTheory Set BDDBasisMetric BDDCovariance BDDPublicDecision
open BDDApprox BDDGridBudget BDDWalk BDDDescent
open private BDDRoundingPrecision.render_meas BDDRoundingPrecision.argument_meas from SecurityProofs.Lattice.RoundingPrecision
open private BDDApprox.width_pos BDDApprox.integerProb from SecurityProofs.Lattice.FiniteDecoder.Finite
open scoped ENNReal
noncomputable section
set_option maxHeartbeats 550000

/-- Perturbation of the independent Gaussian scalar in the public decision. -/
theorem scalar_width_gap (q m : ℕ) [NeZero q] (D : E n ≃L[ℝ] E n) {R u v : ℝ}
    (hR : 0<R) (hu : 0<u) (huv : u≤v) (x : E n) (A : Set (Input q n m (ZMod q))) :
    |acceptance q m D hR u x A - acceptance q m D hR v x A| ≤ m*(1-u/v) := by
  let law := (BDDDGSFiber.law D R hR).toMeasure
  have one (S : Set ℝ) (ms : MeasurableSet S) :
      |(gaussian u).real S - (gaussian v).real S| ≤ 1-u/v := by
    have g := BDDLipschitz.gaussian_event hu huv 1 (univ.pi fun _ : Fin 1 => S) (MeasurableSet.univ_pi fun _ => ms)
    simpa [Measure.real,Measure.pi_pi] using g
  have gap (S : Set (IVec n × ℝ)) (ms : MeasurableSet S) :
      |(law.prod (gaussian u)).real S - (law.prod (gaussian v)).real S| ≤ 1-u/v :=
    BDDDecision.add_randomness law _ _ one S ms
  exact BDDDecision.add_randomness (uniformLaw (BDDActualRows.Row q n)) _ _
    (independent_gap _ _ gap m) (instanceOf q D x ⁻¹' A)
    (BDDRoundingPrecision.render_meas q _ (BDDRoundingPrecision.argument_meas q D x) A.toFinite.measurableSet)

/-- Bias for an arbitrary integer-tape decision at a supplied finite scalar width. -/
private theorem finite_bias_at (q m K : ℕ) [NeZero q] (T : NoiseTable) (D : E n ≃L[ℝ] E n)
    {r s : ℝ} (hr : 0<r) (hs : 0<s) (A : Set (Input q n m (ZMod q))) (pos : 0<T.bins)
    (y : E n) (i : Fin (count K+1)) :
    |((finiteOracle q m K T D hr s A) y i).toMeasure.real {true}-
      acceptance q m D (BDDApprox.width_pos hr K i) s y A| ≤ m*rowError T q s := by
  classical
  let Q := integerLaw q m D (BDDApprox.width_pos hr K i) (coins T.bins T.piSteps T.order T.radius T.coinBits T.extraBits)
  let f := fun t => decide (outputs q (discretization T) D y s t ∈ A)
  have eq : f ⁻¹' {true} = outputs q (discretization T) D y s ⁻¹' A := by ext t;simp [f]
  haveI : IsProbabilityMeasure Q := by dsimp only [Q]; infer_instance
  change |(Q.toPMF.map f).toMeasure.real {true}-_| ≤ _
  unfold Measure.real
  rw [PMF.toMeasure_map_apply _ _ _ Measurable.of_discrete (measurableSet_singleton _),Measure.toPMF_toMeasure,eq]
  exact finite_decision q m T.bins T.piSteps T.order T.radius T.coinBits T.extraBits pos D y
    (BDDApprox.width_pos hr K i) hs A

/-- Any finite width within the indicated relative interval is sufficient. -/
theorem rational_width_bias (q m K : ℕ) [NeZero q] (hq : 0<q) (hm : m≤K) (hK : 64≤K)
    (D : E n ≃L[ℝ] E n) {r v : ℝ} (hr : 0<r) (_hv : 0<v) (s : ℚ) (hs : 0<s) (hle : (s:ℝ)≤v)
    (cert : 1-(s:ℝ)/v ≤ 1/(8*(K:ℝ)^25)) (A : Set (Input q n m (ZMod q))) :
    AtRationalWidths q m K D hr v A (finiteOracle q m K (settings (2*K) q s) D hr s A) := by
  intro y i
  have kp : 0<K := by omega
  have kpr : 0<(K:ℝ) := by exact_mod_cast kp
  have mK : (m:ℝ)≤K := by exact_mod_cast hm
  let T := settings (2*K) q s
  have pos : 0<T.bins := pow_pos (pow_pos (by omega : 0<2*K) _) _
  have realpos : 0<(s:ℝ) := by exact_mod_cast hs
  have left := (finite_bias_at q m K T D hr realpos A pos y i).trans
    (tuned_quality q m (2*K) s hs hq (by omega) (by omega))
  have right := (scalar_width_gap q m D (BDDApprox.width_pos hr K i) realpos hle y A).trans
    ((mul_le_mul_of_nonneg_left cert (Nat.cast_nonneg m)).trans (mul_le_mul_of_nonneg_right mK (by positivity)))
  apply (abs_sub_le _ (acceptance q m D (BDDApprox.width_pos hr K i) s y A) _).trans
  apply (add_le_add left right).trans
  have rightEq : (K:ℝ)*(1/(8*(K:ℝ)^25)) = (1/(K:ℝ)^24)/8 := by field_simp <;> ring
  have leftEq : tolerance (2*K)/4 = (1/(K:ℝ)^24)/(4*(2:ℝ)^24) := by
    simp only [tolerance,Nat.cast_mul,Nat.cast_ofNat,mul_pow]
    field_simp <;> ring
  rw [rightEq,leftEq,tolerance]
  have nonneg : 0≤1/(K:ℝ)^24 := by positivity
  linarith only [nonneg]

/-- A relative approximation to an arbitrary positive width. The dyadic
denominator 2^j is chosen from an upper bound M on the inverse width. -/
def dyadicWidth (v : ℝ) (j : ℕ) : ℚ := (⌊(2:ℝ)^j*v⌋:ℤ)/(2:ℚ)^j

theorem dyadicWidth_cert (K M : ℕ) {v : ℝ} (hK : 1≤K) (hv : 0<v) (hM : v⁻¹≤M) :
    let j := bits (8*M*K^25)
    let s := dyadicWidth v j
    0<s ∧ (s:ℝ) ≤ v ∧ 1-(s:ℝ)/v ≤ 1/(8*(K:ℝ)^25) := by
  intro j s
  have kp : 0<(K:ℝ) := by exact_mod_cast (show 0<K by omega)
  have Fp : 0<(2:ℝ)^j := by positivity
  have lo := Int.floor_le ((2:ℝ)^j*v)
  have hi := Int.lt_floor_add_one ((2:ℝ)^j*v)
  have eq : (s:ℝ)= (⌊(2:ℝ)^j*v⌋:ℝ)/(2:ℝ)^j := by simp [s,dyadicWidth]
  have val : (s:ℝ) ≤ v := by rw [eq,div_le_iff₀ Fp];simpa only [mul_comm v] using lo
  have near : v-(s:ℝ) < 1/(2:ℝ)^j := by
    rw [eq,sub_lt_iff_lt_add,←add_div,lt_div_iff₀ Fp]
    linarith [mul_comm v ((2:ℝ)^j)]
  have hiF : 8*(M:ℝ)*(K:ℝ)^25 < (2:ℝ)^j := by exact_mod_cast word_space (8*M*K^25)
  have invb : v⁻¹*(8*(K:ℝ)^25) < (2:ℝ)^j :=
    (mul_le_mul_of_nonneg_right hM (by positivity)).trans_lt ((by ring : (M:ℝ)*(8*(K:ℝ)^25)=8*M*K^25) ▸ hiF)
  have bound : 1-(s:ℝ)/v < 1/(8*(K:ℝ)^25) := by
    calc
      _ = (v-(s:ℝ))/v := by field_simp
      _ < (1/(2:ℝ)^j)/v := div_lt_div_of_pos_right near hv
      _ = v⁻¹/((2:ℝ)^j) := by ring
      _ < 1/(8*(K:ℝ)^25) := (div_lt_div_iff₀ Fp (by positivity)).mpr (by simpa using invb)
  have one : (1:ℝ)≤K := by exact_mod_cast hK
  have small : 1/(8*(K:ℝ)^25) ≤ 1 := (div_le_one (by positivity)).mpr (by linarith [one_le_pow₀ one (n:=25)])
  have pos : 0<(s:ℝ) := (div_pos_iff_of_pos_right hv).mp (by linarith [bound.trans_le small])
  exact ⟨by exact_mod_cast pos,val,bound.le⟩

/-- Decoder with an arbitrary positive real ideal width, given its finite
dyadic approximation. Every value passed to the scalar sampler is rational. -/
theorem approximate_decoder (q n m b K L : ℕ) [NeZero q] (hq : 2≤q)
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
    (s : ℚ) (hs : 0<s) (hle : (s:ℝ)≤α/C) (cert : 1-(s:ℝ)/(α/C) ≤ 1/(8*(K:ℝ)^25)) :
    let T := settings (2*K) q s
    let O := finiteOracle q (m+b) K T D hr s (BDDFairCoins.tester q n m b A)
    (centers O d L target).real {ys | BDDFullRadius.answer D target d ys ≠ z} ≤ (sites n L:ℝ)/(K:ℝ)^4 := by
  intro T O
  exact randomized_oracle_full q n m b K L hq A hc ha hr hξ wr he he1 D smooth z target hd cap outer separation half
    hK hm ec warmFloor finalFloor fine hn budget axis adv O
    (rational_width_bias q (m+b) K (by omega) (by omega) hK D hr (div_pos ha (zero_lt_one.trans hc)) s hs hle cert _)

end
end Frodo.Security.Lattice.BDDFiniteGaussian

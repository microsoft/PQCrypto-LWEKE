import SecurityProofs.Lattice.FiniteDecoder.Mask
import SecurityProofs.Lattice.FiniteDecoder.Final
import SecurityProofs.Lattice.FiniteDecoder.Cost
import SecurityProofs.Lattice.GaussianSampler.Widths

/-! A bounded fair-bit implementation of the public decision queries,
with dyadic mask generation for every modulus and an approximate rational
scalar noise scale. -/
namespace Frodo.Security.Lattice.BDDApprox
open MeasureTheory BDDBasisMetric BDDCovariance BDDGridBudget BDDWalk BDDDescent BDDFiniteGaussian
open BDDOracleWords (wordLimit)
open private width_pos from SecurityProofs.Lattice.FiniteDecoder.Finite
open private BDDOracleWords.width_bound from SecurityProofs.Lattice.BoundedWords
open scoped ENNReal Classical
noncomputable section
set_option maxHeartbeats 550000

def sampleBit {X : Type*} [MeasurableSpace X] [Countable X] [MeasurableSingletonClass X]
    (μ : Measure X) [IsProbabilityMeasure μ] (f : X→Bool) : PMF Bool := μ.toPMF.map f

theorem true_bit {X : Type*} [MeasurableSpace X] [Countable X] [MeasurableSingletonClass X]
    (μ : Measure X) [IsProbabilityMeasure μ] (f : X→Bool) : (sampleBit μ f).toMeasure.real {true}=μ.real (f ⁻¹' {true}) := by
  unfold sampleBit Measure.real
  rw [PMF.toMeasure_map_apply _ _ _ Measurable.of_discrete (measurableSet_singleton _),Measure.toPMF_toMeasure]

def withMask (q n w : ℕ) [NeZero q] {X : Type*} (f : Mask q n × X → Bool) (v : Fin (2^w) × X) :=
  match drawMask q n w v.1 with
  | some a => f (a,v.2)
  | none => false

def binaryBit (q n w : ℕ) [NeZero q] {X : Type*} [MeasurableSpace X] [Countable X] [MeasurableSingletonClass X]
    (μ : Measure X) [IsProbabilityMeasure μ] (f : Mask q n × X → Bool) : PMF Bool :=
  sampleBit ((uniformLaw (Fin (2^w))).prod μ) (withMask q n w f)

theorem binary_gap (q n k : ℕ) [NeZero q] {X : Type*} [MeasurableSpace X] [Countable X] [MeasurableSingletonClass X]
    (μ : Measure X) [IsProbabilityMeasure μ] (f : Mask q n × X → Bool) :
    |(binaryBit q n (maskWidth q n k) μ f).toMeasure.real {true} -
      (sampleBit ((uniformLaw (Mask q n)).prod μ) f).toMeasure.real {true}| ≤ 1/(2:ℝ)^k := by
  let w := maskWidth q n k
  have eq : (withMask q n w f) ⁻¹' {true} = liftMask q n w (f ⁻¹' {true}) := by
    ext v;cases h : drawMask q n w v.1 <;> simp [withMask,liftMask,h]
  simp only [binaryBit,true_bit];change |((uniformLaw (Fin (2^w))).prod μ).real ((withMask q n w f) ⁻¹' {true}) - _| ≤ _
  rw [eq,mask_event]
  let p := ((uniformLaw (Mask q n)).prod μ).real (f ⁻¹' {true})
  have p0 : 0≤p := measureReal_nonneg
  have p1 : p≤1 := measureReal_le_one
  have keep := mask_survival q n k
  change |keepMask q n w*p-p| ≤ _
  rw [abs_of_nonpos (by nlinarith only [mul_le_mul_of_nonneg_right keep.2.1 p0] : keepMask q n w*p-p≤0)]
  calc
    _ = (1-keepMask q n w)*p := by ring
    _ ≤ (1-keepMask q n w)*1 := mul_le_mul_of_nonneg_left p1 (sub_nonneg.mpr keep.2.1)
    _ ≤ _ := by simpa only [mul_one] using keep.2.2

def localRows (m : ℕ) (D : E n ≃L[ℝ] E n) {R : ℝ} (hr : 0<R) (P : PMF ℤ) : Measure (Fin m → IVec n × ℤ) :=
  Measure.pi (fun _ : Fin m => (BDDDGSFiber.law D R hr).toMeasure.prod P.toMeasure)

instance localRows_probability (m : ℕ) (D : E n ≃L[ℝ] E n) {R : ℝ} (hr : 0<R) (P : PMF ℤ) :
    IsProbabilityMeasure (localRows m D hr P) := by
  unfold localRows;let ν := (BDDDGSFiber.law D R hr).toMeasure.prod P.toMeasure
  letI each : ∀ _ : Fin m,IsProbabilityMeasure ν := fun _ => inferInstanceAs (IsProbabilityMeasure ((BDDDGSFiber.law D R hr).toMeasure.prod P.toMeasure))
  change IsProbabilityMeasure (Measure.pi (fun _ : Fin m => ν))
  infer_instance

def bitOracle (q m K B : ℕ) [NeZero q] (T : NoiseTable) (D : E n ≃L[ℝ] E n) {r : ℝ}
    (hr : 0<r) (s : ℝ) (A : Set (Input q n m (ZMod q))) : Oracle n K := fun y i =>
  let coins' := coins T.bins T.piSteps T.order T.radius T.coinBits T.extraBits
  binaryBit q n (maskWidth q n (K*32)) (localRows m D (width_pos hr K i) coins') (fun t =>
    if safeRows B t then decide (BDDFiniteGaussian.outputs q (discretization T) D y s t ∈ A) else false)

def bitOracleQ (q m K B : ℕ) [NeZero q] (T : NoiseTable) (M : Bases n) (D : E n ≃L[ℝ] E n)
    {r : ℚ} (hr : 0<r) (s : ℚ) (test : Input q n m (ZMod q) → Bool) : ROracle n K := fun y i =>
  let coins' := coins T.bins T.piSteps T.order T.radius T.coinBits T.extraBits
  let R := multiplier K i*r
  have pos : 0<(R:ℝ) := by exact_mod_cast mul_pos (zero_lt_one.trans_le (multiplier_ge K i)) hr
  binaryBit q n (maskWidth q n (K*32)) (localRows m D pos coins') (wordBit q (discretization T) B M y s test)

theorem bitOracleQ_correct (q m K B : ℕ) [NeZero q] (T : NoiseTable) (M : Bases n) {D : E n ≃L[ℝ] E n}
    (ok : Represents M D) {r : ℚ} (hr : 0<r) (s : ℚ) (test : Input q n m (ZMod q) → Bool)
    (y : RationalPoint n) (i : Fin (count K+1)) :
    bitOracleQ q m K B T M D hr s test y i =
      bitOracle q m K B T D (by exact_mod_cast hr : 0<(r:ℝ)) (s:ℝ) {u | test u=true} (point y) i := by
  unfold bitOracleQ bitOracle;dsimp only;simp only [Rat.cast_mul]
  congr 1;funext u
  have bit (b : Bool) [Decidable (b=true)] : decide (b=true)=b := by cases b <;> simp
  simp only [wordBit,renderQ_correct q _ M ok,Set.mem_setOf_eq,bit]

private theorem error_budget (K m : ℕ) (hK : 64≤K) (hm : m≤K) :
    1/(2:ℝ)^(K*32) + (m*(1/(2:ℝ)^(K*32)) + tolerance (2*K)/4) + m*(1/(8*(K:ℝ)^25)) ≤ tolerance K/4 := by
  let P : ℝ := K
  have p64 : 64≤P := by dsimp [P];exact_mod_cast hK
  have p0 : 0<P := by linarith
  have p1 : 1≤P := by linarith
  have cmp : P^32 ≤ (2:ℝ)^(K*32) := by
    rw [pow_mul];exact pow_le_pow_left₀ p0.le (by dsimp [P];exact_mod_cast (@Nat.lt_two_pow_self K).le) _
  have err : 1/(2:ℝ)^(K*32) ≤ 1/P^32 := one_div_le_one_div_of_le (by positivity) cmp
  have mP : (m:ℝ)≤P := by dsimp [P];exact_mod_cast hm
  have tail := mul_le_mul mP err (by positivity) p0.le
  have width := mul_le_mul_of_nonneg_right mP (by positivity : 0≤1/(8*P^25))
  have tab : tolerance (2*K)/4 ≤ (1/P^24)/16 := by
    have z : tolerance (2*K)/4 = (1/P^24)/(4*(2:ℝ)^24) := by
      dsimp [P,tolerance];push_cast;rw [mul_pow];field_simp <;> ring
    rw [z];apply div_le_div_of_nonneg_left (by positivity) (by norm_num) (by norm_num)
  have small : 2*P/P^32 ≤ (1/P^24)/16 := by
    rw [show 2*P/P^32 = (2/P^7)/P^24 by field_simp <;> ring]
    have z : 32≤P^7 := (show (32:ℝ)≤64^7 by norm_num).trans (pow_le_pow_left₀ (by norm_num) p64 _)
    have h := (div_le_iff₀ (by positivity : 0<P^7)).mpr (show 2≤(1/16:ℝ)*P^7 by linarith only [z])
    exact (div_le_div_of_nonneg_right h (by positivity : 0≤P^24)).trans_eq (by ring)
  have t₁ : 1/P^32+P*(1/P^32) ≤ (1/P^24)/16 := by
    apply le_trans _ small
    rw [←one_add_mul,one_div,div_eq_mul_inv]
    exact mul_le_mul_of_nonneg_right (by linarith only [p1]) (by positivity)
  have wz : P*(1/(8*P^25)) = (1/P^24)/8 := by field_simp <;> ring
  change _ ≤ (1/P^24)/4
  linarith only [err,tail,tab,small,t₁,width,wz]

theorem binary_accuracy (q m K a : ℕ) [NeZero q] (hq : 0<q) (hK : 64≤K) (hm : m≤K)
    (D : E n ≃L[ℝ] E n) {r v : ℝ} (hr : 0<r) (s : ℚ) (hs : 0<s) (up : (s:ℝ)≤v)
    (width : 1-(s:ℝ)/v ≤ 1/(8*(K:ℝ)^25)) (scale : max 1 ‖D.symm.toContinuousLinearMap‖*r ≤ (2:ℝ)^a)
    (A : Set (Input q n m (ZMod q))) :
    let T := settings (2*K) q s
    AtRationalWidths q m K D hr v A (bitOracle q m K (wordLimit n a K) T D hr s A) := by
  intro T y i
  let e := 1/(2:ℝ)^(K*32)
  let P := coins T.bins T.piSteps T.order T.radius T.coinBits T.extraBits
  let rows := localRows m D (width_pos hr K i) P
  let f := fun t => if safeRows (wordLimit n a K) t then decide (BDDFiniteGaussian.outputs q (discretization T) D y s t ∈ A) else false
  have b : |(bitOracle q m K (wordLimit n a K) T D hr s A y i).toMeasure.real {true} -
        (wordOracle q m K (wordLimit n a K) T D hr s A y i).toMeasure.real {true}| ≤ e := binary_gap q n (K*32) rows f
  have tail (j) : (BDDDGSFiber.law D ((multiplier K j:ℝ)*r) (width_pos hr K j)).toMeasure.real
      {k | TooLarge (wordLimit n a K) k} ≤ e := by
    dsimp only [e];rw [one_div];apply BDDOracleWords.overflow
    rw [pow_add]
    have mx : 0≤max 1 ‖D.symm.toContinuousLinearMap‖*r := mul_nonneg (le_max_of_le_left (by norm_num)) hr.le
    have mpos : (0:ℝ)≤multiplier K j := (show (1:ℝ)≤multiplier K j by exact_mod_cast multiplier_ge K j).trans' (by norm_num)
    calc _ = (max 1 ‖D.symm.toContinuousLinearMap‖*r)*(multiplier K j:ℝ) := by ring
         _ ≤ _ := mul_le_mul scale (BDDOracleWords.width_bound (by omega) j) mpos (by positivity)
  have hs' : 0<(s:ℝ) := by exact_mod_cast hs
  have w := word_error q m K (wordLimit n a K) T D hr hs' A (pow_pos (pow_pos (by omega : 0<2*K) _) _) tail y i
  have c := scalar_width_gap q m D (width_pos hr K i) hs' up y A
  have t := tuned_quality q m (2*K) s hs hq (by omega) (by omega)
  have total := (abs_sub_le _ _ _).trans (add_le_add ((abs_sub_le _ _ _).trans (add_le_add b w)) c)
  apply total.trans
  rw [mul_add]
  exact (add_le_add (add_le_add_right (add_le_add_right t _) _) (mul_le_mul_of_nonneg_left width (Nat.cast_nonneg m))).trans (error_budget K m hK hm)

/-- With the fixed polynomial search schedule, one independent decoding run
returns the unique promised lattice point with probability at least 3/4. -/
theorem binary_decoder (q n m b L u H a : ℕ) [NeZero q] (hq : 2≤q) (hn : 0<n)
    (dec : BDDFairCoins.Bits b × Input q n m (ZMod q) → Bool)
    {C α ξ ε sepLength : ℝ} (hc : 1<C) (ha : 0<α) {r d : ℚ} (hr : 0<r) (hd : 0<d) (s : ℚ)
    (spos : 0<s) (up : (s:ℝ)≤α/C)
    (width : 1-(s:ℝ)/(α/C) ≤ 1/(8*(publicK n m b L u H:ℝ)^25)) (hξ : 0≤ξ) (wr : C*(q:ℝ)*ξ ≤ (r:ℝ)) (he : 0≤ε) (he1 : ε<1)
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
    let P := bitOracleQ q (m+b) K (wordLimit n a K) T M D hr s (runTest q n m b dec)
    (centersQ P d L x).real {ys | answerQ M x d ys ≠ z} ≤ 1/4 := by
  intro K T P
  have k64 : 64≤K := by dsimp [K,publicK];omega
  have kH : H≤K := by dsimp [K,publicK];omega
  have rpos : 0<(r:ℝ) := by exact_mod_cast hr
  have dpos : 0<(d:ℝ) := by exact_mod_cast hd
  have gainK : gain n^2 ≤ K := by dsimp [K,publicK];omega
  have arg := scale_bounds q K L u D rpos dpos low hi (by dsimp [K,publicK];omega)
  let A := BDDFairCoins.tester q n m b {u | dec u=true}
  let O := bitOracle q (m+b) K (wordLimit n a K) T D rpos (s:ℝ) A
  have sim (y : RationalPoint n) (i) : P y i=O (point y) i := by
    dsimp only [P,O,A];rw [←test_event]
    apply bitOracleQ_correct q (m+b) K _ T M ok hr
  rw [rational_failure (by omega : 0<K) M ok P O sim x hd.le L z]
  apply (randomized_oracle_full q n m b K L hq {u | dec u=true} hc ha rpos hξ wr he he1 D smooth z
    (point x) dpos cap outer separation half k64 (by dsimp [K,publicK];omega) ec arg.1 arg.2.1 arg.2.2 hn gainK
    (by dsimp [K,publicK];omega) _ O _).trans (public_error n m b L u H)
  · exact (div_le_div_of_nonneg_left (by norm_num) (by exact_mod_cast hH) (by exact_mod_cast kH)).trans adv
  · exact binary_accuracy q (m+b) K a (by omega) k64 (by dsimp [K,publicK];omega) D rpos s spos up width scale A

theorem mask_word_bits (q n k Q : ℕ) [NeZero q] (hq : q≤2^Q) :
    maskWidth q n k≤Q*n+1+k := by
  have qpos : q^n≠0 := pow_ne_zero _ (NeZero.ne _)
  have b : q^n≤2^(Q*n) := by rw [pow_mul];exact Nat.pow_le_pow_left hq _
  have bl := (Nat.log2_lt qpos).mpr (b.trans_lt (show 2^(Q*n)<2^(Q*n+1) by
    rw [pow_succ]
    have hp : 0<(2:ℕ)^(Q*n) := by positivity
    omega))
  dsimp [maskWidth,bits];omega

end
end Frodo.Security.Lattice.BDDApprox

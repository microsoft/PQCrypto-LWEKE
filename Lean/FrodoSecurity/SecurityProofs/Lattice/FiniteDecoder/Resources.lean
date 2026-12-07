import SecurityProofs.Lattice.FiniteDecoder.Bits
import SecurityProofs.Lattice.GaussianSampler.Sampler

/-! Resource certificates for the same bounded fair-bit decoder.
A scalar table is prepared once. Every indexed decision consumes one mask
word, and one independent pair of scalar words per lattice sample. -/
namespace Frodo.Security.Lattice.BDDApprox
open MeasureTheory BDDBasisMetric BDDCovariance BDDGridBudget BDDWalk BDDDescent BDDFiniteGaussian
open BDDOracleWords (wordLimit)
open private BDDFullRadius.firstValid_eq from SecurityProofs.Lattice.FullRadius
open WordSampler (tableBitCost setupPolynomial)

abbrev DGSDraws (n K L rows : ℕ) := Calls n K L × Fin rows

abbrev FairBits (q n K L rows : ℕ) (T : NoiseTable) :=
  Calls n K L × (Fin (maskWidth q n (K*32)) ⊕ (Fin rows × (Fin T.coinBits ⊕ Fin T.extraBits)))

def queryTotal (n K L : ℕ) := (2*n+1)*sites n L*(8*(K^32+1)*K^84)

theorem dgs_count (n K L rows : ℕ) :
    Fintype.card (DGSDraws n K L rows)=queryTotal n K L*rows := by
  unfold DGSDraws;rw [Fintype.card_prod,call_count,Fintype.card_fin];rfl

theorem bit_count (q n K L rows : ℕ) (T : NoiseTable) :
    Fintype.card (FairBits q n K L rows T) =
      queryTotal n K L*(maskWidth q n (K*32)+rows*(T.coinBits+T.extraBits)) := by
  unfold FairBits;rw [Fintype.card_prod,call_count];simp only [queryTotal,Fintype.card_sum,Fintype.card_fin,Fintype.card_prod]

def pathBits (n L W : ℕ) := 4*W+(gain n^2+L)*(16*W)

theorem branch_words (W : ℕ) (hw : 8*n+6≤W) (hg : gain n≤W) (d : ℚ) (hd : Fits W d)
    (L : ℕ) (hL : L≤W) (F : RTest n) (x : RationalPoint n) (hx : VecFits W x) (i : BDDFullRadius.Seeds n)
    (y : RationalPoint n) (hy : y∈(pathsQ F d L (seedQ x d i)).support) :
    VecFits (pathBits n L W) y :=
  path_words W hw hg d hd L hL F _ (seed_fits W hw d hd x hx i) _ hy

/-- Every branch has the same draw schedule, including a branch with an
oversized DGS reply or an incomplete mask block. Such draws can be
skipped on rejection without increasing either bound. -/
theorem schedule (q n m b L K Q : ℕ) [NeZero q] (hq : q≤2^Q) (hk : 1≤K) (s : ℚ) (hs : 0<s) :
    let T := settings (2*K) q s
    let calls := queryTotal n K L
    Fintype.card (DGSDraws n K L (m+b))=calls*(m+b) ∧
    Fintype.card (FairBits q n K L (m+b) T) ≤ calls*(Q*n+1+K*32+
      (m+b)*(192*bits (2*K)+1+(bits s.num.natAbs+bits q+bits s.den+1))) ∧
    tableBitCost T.bins T.piSteps T.order T.coinBits T.radius ≤ setupPolynomial (2*K) := by
  intro T calls;refine ⟨dgs_count ..,?_,WordSampler.tuned_table_bit_work (2*K) q s (by omega)⟩
  rw [bit_count]
  exact Nat.mul_le_mul_left calls (Nat.add_le_add (mask_word_bits q n (K*32) Q hq)
    (Nat.mul_le_mul_left _ (Nat.add_le_add (WordSampler.low_word_size (2*K))
      (WordSampler.high_word_size q s (Nat.pos_of_ne_zero (NeZero.ne _)) hs))))

/-- A metered dot product. One multiplication and one addition are allowed
for every coefficient. The pair's second projection counts these operations. -/
def dotWork (a b : RationalPoint n) : ℚ × ℕ := ∑ i,(a i*b i,2)

theorem dot_value (a b : RationalPoint n) : (dotWork a b).1=∑ i,a i*b i := by
  change (AddMonoidHom.fst ℚ ℕ) (∑ i : Fin n,(a i*b i,2)) = _
  rw [map_sum];rfl
theorem dot_work (a b : RationalPoint n) : (dotWork a b).2=n*2 := by
  change (AddMonoidHom.snd ℚ ℕ) (∑ i : Fin n,(a i*b i,2)) = _
  rw [map_sum];simp

def matWork (M : MatQ n) (x : RationalPoint n) : RationalPoint n × ℕ :=
  let rows := fun i => dotWork (M i) x
  (fun i => (rows i).1, ∑ i, (rows i).2)

theorem mat_value (M : MatQ n) (x : RationalPoint n) : (matWork M x).1=mulQ M x := by
  funext i;simp [matWork,mulQ,dot_value]
theorem mat_work (M : MatQ n) (x : RationalPoint n) : (matWork M x).2=n*(n*2) := by
  simp [matWork,dot_work]

/-- Includes both public matrix products, the sum with the target, the dot
product, the offset and scalar divisions, rounding, and reduction modulo q. -/
def rowRun (q G : ℕ) (M : Bases n) (x : RationalPoint n) (s : ℚ) (mask : Mask q n) (k : IVec n) (noise : ℤ) :
    ZMod q × ℕ :=
  let z := matWork M.dgs (vecQ k)
  let u := matWork M.primal (vecQ (fun j => ((mask j).val:ℤ)))
  let p := dotWork (x+u.1) z.1
  (((round ((q:ℚ)*(p.1/q + s*noise/G)) : ℤ) : ZMod q),z.2+u.2+n+p.2+7)

theorem row_run (q G : ℕ) (M : Bases n) (x : RationalPoint n) (s : ℚ)
    (t : BDDFiniteGaussian.IntTapes q n m) (i : Fin m) :
    rowRun q G M x s t.1 (t.2 i).1 (t.2 i).2 =
      ((renderQ q G M x s t).2 i,4*n^2+3*n+7) := by
  apply Prod.ext
  · simp only [rowRun,mat_value,dot_value];rfl
  · simp only [rowRun,mat_work,dot_work];ring

/-- Binary storage for a complete DGS response at every public width.
The bound uses a polynomial upper bound for the logarithm in the exact
encoding, so it also applies without computing logarithms at runtime. -/
def responseBits (n a K : ℕ) :=
  let s := a+K^64
  s+(1+K*32+(3+2*s)*n)+1

theorem dgs_word_bits (n a K : ℕ) {k : IVec n} (safe : ¬TooLarge (BDDOracleWords.wordLimit n a K) k) (i : Fin n) :
    (k i).natAbs ≤ 2^responseBits n a K := by
  have good : (k i).natAbs<BDDOracleWords.wordLimit n a K := lt_of_not_ge fun h => safe ⟨i,h⟩
  apply good.le.trans ((BDDOracleWords.cutoff_bits n (a+K^64) (K*32)).le.trans _)
  apply Nat.pow_le_pow_right (by decide)
  dsimp [responseBits]
  have h := Nat.log_le_self 2 (1+K*32+(3+2*(a+K^64))*n)
  omega


/-- After independent repetitions, verify candidates against the original
BDD target and radius. The first valid candidate is returned. -/
def repeatQ (M : Bases n) (target : RationalPoint n) (d : ℚ) {t : ℕ}
    (ys : Fin t → BDDFullRadius.Seeds n → RationalPoint n) : IVec n :=
  let f := fun j => answerQ M target d (ys j)
  (((ordered (Fin t)).find? (fun j => checkQ M target d (f j))).map f).getD 0

theorem amplifyQ (M : Bases n) {D : E n ≃L[ℝ] E n} (ok : Represents M D)
    (target : RationalPoint n) {d : ℚ} (hd : 0≤d) (z : IVec n) (cap : ‖point target-freq D z‖ ≤ (d:ℝ))
    (unique : ∀ w, ‖point target-freq D w‖ ≤ (d:ℝ) → w=z)
    (μ : Measure (BDDFullRadius.Seeds n → RationalPoint n)) [IsProbabilityMeasure μ] {δ : ℝ}
    (single : μ.real {a | answerQ M target d a ≠ z} ≤ δ) (t : ℕ) :
    (Measure.pi (fun _ : Fin t => μ)).real {ω | repeatQ M target d ω ≠ z} ≤ δ^t := by
  let bad := {a | answerQ M target d a ≠ z}
  have incl : {ω : Fin t → BDDFullRadius.Seeds n → RationalPoint n | repeatQ M target d ω ≠ z} ⊆
      Set.univ.pi (fun _ => bad) := by
    intro ω fail j _ good
    apply fail
    let f := fun i => answerQ M target d (ω i)
    have eq : repeatQ M target d ω=BDDFullRadius.firstValid D (point target) (d:ℝ) f := by
      simp only [repeatQ,BDDFullRadius.firstValid,checkQ_correct M ok target hd,f]
    exact eq.trans (BDDFullRadius.firstValid_eq D z (point target) cap unique f j good)
  apply (measureReal_mono incl).trans
  rw [measureReal_def,Measure.pi_pi,Finset.prod_const,Finset.card_univ,Fintype.card_fin,ENNReal.toReal_pow]
  exact pow_le_pow_left₀ measureReal_nonneg single t

/-- The local seed words are processed by the verified binary table lookup
and bit-level jitter implementation. -/
noncomputable def compiledOracle (q m K B : ℕ) [NeZero q] (T : NoiseTable) (M : Bases n) (D : E n ≃L[ℝ] E n)
    {r : ℚ} (hr : 0<r) (s : ℚ) (test : Input q n m (ZMod q) → Bool) : ROracle n K := fun y i =>
  let noise := WordSampler.Binary.binaryCoins T.bins T.piSteps T.order T.radius T.coinBits T.extraBits
  let R := multiplier K i*r
  have pos : 0<(R:ℝ) := by exact_mod_cast mul_pos (zero_lt_one.trans_le (multiplier_ge K i)) hr
  binaryBit q n (maskWidth q n (K*32)) (localRows m D pos noise) (wordBit q (discretization T) B M y s test)

theorem compiled_oracle (q m K B : ℕ) [NeZero q] (T : NoiseTable) (pos : 0<T.bins) (M : Bases n)
    (D : E n ≃L[ℝ] E n) {r : ℚ} (hr : 0<r) (s : ℚ) (test : Input q n m (ZMod q)→Bool) :
    compiledOracle q m K B T M D hr s test=bitOracleQ q m K B T M D hr s test := by
  funext y i
  have hp : 0<((multiplier K i*r:ℚ):ℝ) := by exact_mod_cast mul_pos (zero_lt_one.trans_le (multiplier_ge K i)) hr
  exact congrArg (fun p : PMF ℤ => binaryBit q n (maskWidth q n (K*32)) (localRows m D hp p)
    (wordBit q (discretization T) B M y s test)) (WordSampler.Binary.binary_law _ _ _ _ _ _ pos)

/-- Full-radius worst-case decoding with arbitrary bounded-bit randomized
LWE tests. The same schedule gives a failure bound after t repetitions,
the number of lattice samples and fair bits, and a one-time table setup
bound in the schoolbook arithmetic cost model. -/
theorem certified_decoder (q n m b L u H a Q t : ℕ) [NeZero q] (hq : 2≤q) (hn : 0<n) (qword : q≤2^Q)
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
    let P := compiledOracle q (m+b) K (wordLimit n a K) T M D hr s (runTest q n m b dec)
    let μ := centersQ P d L x
    (Measure.pi (fun _ : Fin t => μ)).real {ys | repeatQ M x d ys ≠ z} ≤ (1/4:ℝ)^t ∧
    Fintype.card (Fin t × DGSDraws n K L (m+b))=t*(queryTotal n K L*(m+b)) ∧
    Fintype.card (Fin t × FairBits q n K L (m+b) T) ≤ t*(queryTotal n K L*(Q*n+1+K*32+
      (m+b)*(192*bits (2*K)+1+(bits s.num.natAbs+bits q+bits s.den+1)))) ∧
    (WordSampler.Binary.bitTable T.bins T.piSteps T.order T.coinBits T.radius).2 ≤ 32*setupPolynomial (2*K) ∧
    WordSampler.Binary.drawBudget T.radius T.coinBits T.extraBits ≤
      WordSampler.Binary.onlinePolynomial (2*K) (bits s.num.natAbs+bits q+bits s.den+1) := by
  intro K T P μ
  have kp : 1≤K := by dsimp [K,publicK];omega
  have res := schedule q n m b L K Q qword kp s spos
  have single := binary_decoder q n m b L u H a hq hn dec hc ha hr hd s spos up width hξ wr he he1 M D ok smooth
    z x cap outer separation half low hi scale hH adv ec
  haveI prob : IsProbabilityMeasure μ := by dsimp only [μ,centersQ];infer_instance
  have once : μ.real {ys | answerQ M x d ys ≠ z} ≤ 1/4 := by
    dsimp only [μ,P]
    rw [compiled_oracle _ _ _ _ T (pow_pos (pow_pos (by omega : 0<2*K) _) _)]
    exact single
  refine ⟨amplifyQ M ok x hd.le z cap ?_ μ once t,?_,?_,
    (WordSampler.Binary.tuned_binary_table (2*K) q s (by omega)).2,
    WordSampler.Binary.tuned_draw_cost (2*K) q s (by omega) spos⟩
  · intro w yes;by_contra ne
    have dd := dist_triangle (freq D z) (point x) (freq D w)
    rw [dist_comm (freq D z) (point x),dist_eq_norm (point x) (freq D z),dist_eq_norm (point x) (freq D w)] at dd
    linarith only [yes,cap,dd,separation w ne,half]
  · rw [Fintype.card_prod,Fintype.card_fin,res.1]
  · rw [Fintype.card_prod,Fintype.card_fin];exact Nat.mul_le_mul_left _ res.2.1

end Frodo.Security.Lattice.BDDApprox

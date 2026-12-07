import SecurityProofs.Lattice.GaussianSampler.Error
import SecurityProofs.Lattice.FiniteDecoder.Finite

/-! Set all scalar-sampler accuracy parameters from the public BDD budget,
modulus and rational width. Table size and analytic approximation orders
are polynomial in K. Fine-cell precision contributes random bits only. -/
namespace Frodo.Security.Lattice.BDDFiniteGaussian
open BDDApprox BDDGridBudget
set_option maxHeartbeats 650000
set_option maxRecDepth 6000

def bits (v : ℕ) := v.log2 + 1

theorem word_space (v : ℕ) : v < 2^bits v := Nat.lt_log2_self

/-- Size of the proposal interval, measured in standard Gaussian widths. -/
def cutoff (K : ℕ) := K^16

def coarse (J : ℕ) := J^9

def loBits (J : ℕ) := bits (J^12)

def hiBits (q : ℕ) (s : ℚ) := bits ⌈max (s*q) (s*q)⁻¹⌉₊

def settings (K q : ℕ) (s : ℚ) : NoiseTable :=
  let J := cutoff K
  let H := coarse J
  ⟨H,H,H,J*H,loBits J,hiBits q s⟩

private theorem density_tuned {J : ℕ} (hJ : 1≤J) :
    densityError J (coarse J) (coarse J) (coarse J) ≤ 1072/(J:ℝ)^5 := by
  let x := (J:ℝ)
  have one : 1≤x := by dsimp [x];exact_mod_cast hJ
  have xp : 0<x := zero_lt_one.trans_le one
  have p9 : 0<x^9 := by positivity
  have two : x+1≤2*x := by linarith
  change 4/(4*((coarse J):ℝ)+1)*(x+1)^2 + 16*(x+1)/(coarse J)+(8*(x+1)^2)^2/((coarse J:ℝ)+1) ≤ 1072/x^5
  have c : ((coarse J):ℝ)=x^9 := by dsimp [coarse,x];push_cast;rfl
  rw [c]
  calc
    _ ≤ 4/x^9*(2*x)^2+16*(2*x)/x^9+(8*(2*x)^2)^2/x^9 := by
      gcongr <;> first | exact two | positivity | linarith [p9]
    _ = 16/x^7+32/x^8+1024/x^5 := by field_simp;ring
    _ ≤ 16/x^5+32/x^5+1024/x^5 := by
      exact add_le_add_left (add_le_add (div_le_div_of_nonneg_left (by norm_num) (by positivity) (pow_le_pow_right₀ one (by decide : 5≤7))) (div_le_div_of_nonneg_left (by norm_num) (by positivity) (pow_le_pow_right₀ one (by decide : 5≤8)))) _
    _ = _ := by ring

private theorem coarse_error (J : ℕ) (hJ : 1≤J) :
    (deficit (coarse J) (coarse J) (coarse J) (J*coarse J) (loBits J):ℝ) ≤ 3221/(J:ℝ)^2 := by
  let x := (J:ℝ)
  have one : 1≤x := by dsimp [x];exact_mod_cast hJ
  have xp : 0<x := zero_lt_one.trans_le one
  have hp : 0<coarse J := by dsimp [coarse];positivity
  have e := deficit_bound J (coarse J) (coarse J) (coarse J) (loBits J) hJ hp
  have c : ((coarse J):ℝ)=x^9 := by dsimp [coarse,x];push_cast;rfl
  have r : (((J*coarse J:ℕ):ℝ))=x^10 := by push_cast;rw [c];change x*x^9=x^10;ring
  have wc : x^12 ≤ (2:ℝ)^loBits J := by dsimp [x,loBits];exact_mod_cast (word_space (J^12)).le
  have small := inv_anti₀ (by positivity : 0<x^12) wc
  have card : 2*x^10+1≤3*x^10 := by linarith [one_le_pow₀ one (n:=10)]
  apply e.trans
  rw [r]
  calc
    _ ≤ 2/x^2+(3*x^10)*(1072/x^5/x^9+(x^12)⁻¹) := by
      apply add_le_add le_rfl
      apply mul_le_mul card
      · apply add_le_add _ small
        rw [← c]
        exact div_le_div_of_nonneg_right (density_tuned hJ) (Nat.cast_nonneg _)
      · unfold densityError; positivity
      · positivity
    _ = 2/x^2 + 3216/x^4 + 3/x^2 := by field_simp;ring
    _ ≤ 2/x^2 +3216/x^2+3/x^2 := by exact add_le_add_left (add_le_add_right (div_le_div_of_nonneg_left (by norm_num) (by positivity) (pow_le_pow_right₀ one (by decide : 2≤4))) _) _
    _ = _ := by ring

private theorem fine_error (q J : ℕ) (s : ℚ) (hs : 0<s) (hq : 0<q) (hJ : 1≤J) :
    (1+BDDRankOne.dualTail (((s:ℝ)*q)^2))*(2*((q:ℝ)*(s/((coarse J:ℝ)*2^hiBits q s)))) ≤ 6/(J:ℝ)^2 := by
  let x : ℝ := (s:ℝ)*q
  let H : ℝ := coarse J
  let F : ℝ := 2^hiBits q s
  have sp : 0<(s:ℝ) := by exact_mod_cast hs
  have xp : 0<x := mul_pos sp (by exact_mod_cast hq)
  have cp : 0<H := by dsimp [H,coarse];positivity
  have fp : 0<F := by dsimp [F];positivity
  have big : max x x⁻¹ ≤ F := by
    have c : max (s*q) (s*q)⁻¹ ≤ (⌈max (s*q) (s*q)⁻¹⌉₊:ℚ) := Nat.le_ceil _
    have w := (word_space ⌈max (s*q) (s*q)⁻¹⌉₊).le
    dsimp [F,hiBits,x]
    exact_mod_cast c.trans (by exact_mod_cast w)
  have le1 : x≤F := (le_max_left _ _).trans big
  have le2 : x⁻¹≤F := (le_max_right _ _).trans big
  have upper := BDDSeparable.dual_le_geometric (sq_pos_of_pos xp)
  have tail : BDDRankOne.dualTail (x^2) ≤ 2/x^2 := by
    apply upper.trans
    let a := Real.pi*x^2
    have ap : 0<a := mul_pos Real.pi_pos (sq_pos_of_pos xp)
    have exp : 0<Real.exp a := Real.exp_pos _
    have lower : x^2≤Real.exp a-1 := by
      have z := mul_le_mul_of_nonneg_right Real.pi_gt_three.le (sq_nonneg x)
      dsimp [a];nlinarith only [z,Real.add_one_le_exp (Real.pi*x^2),sq_nonneg x]
    have den : 0<Real.exp a-1 := (sq_pos_of_pos xp).trans_le lower
    change 2*Real.exp (-Real.pi*x^2)/(1-Real.exp (-Real.pi*x^2))≤_
    rw [show -Real.pi*x^2 = -a by dsimp [a];ring,Real.exp_neg]
    apply (show 2*(Real.exp a)⁻¹/(1-(Real.exp a)⁻¹)=2/(Real.exp a-1) by field_simp).le.trans
    exact div_le_div_of_nonneg_left (by norm_num) (sq_pos_of_pos xp) lower
  have o : (1:ℝ)≤J := by exact_mod_cast hJ
  have h2 : (J:ℝ)^2 ≤ H := by dsimp [H,coarse];push_cast;apply pow_le_pow_right₀ o (by decide)
  have middle : (1+2/x^2)*(2*x/(H*F)) ≤ 6/H := by
    have h : 2*x+4*x⁻¹ ≤ 6*F := by linarith
    apply (le_div_iff₀ cp).mpr
    apply (le_of_mul_le_mul_right (a:=F) _ fp)
    calc
      _ = 2*x+4*x⁻¹ := by field_simp;ring
      _ ≤ 6*F := h
  change (1+BDDRankOne.dualTail (x^2))*(2*((q:ℝ)*(s/(H*F)))) ≤ _
  rw [show 2*((q:ℝ)*(s/(H*F)))=2*x/(H*F) by dsimp [x];ring]
  apply (mul_le_mul_of_nonneg_right (add_le_add_right tail 1) (by positivity)).trans
  exact middle.trans (div_le_div_of_nonneg_left (by norm_num) (by positivity) h2)

/-- All table and sampling precision hypotheses for the finite BDD decision
oracle are discharged, uniformly in the rational scalar width and modulus. -/
theorem tuned_quality (q m K : ℕ) (s : ℚ) (hs : 0<s) (hq : 0<q) (hK : 64≤K) (hm : m≤K) :
    m*rowError (settings K q s) q s ≤ tolerance K/4 := by
  let J := cutoff K
  have kp : 0<(K:ℝ) := by exact_mod_cast (show 0<K by omega)
  have ko : 1≤(K:ℝ) := by exact_mod_cast (show 1≤K by omega)
  have j1 : 1≤J := Nat.one_le_pow _ _ (by omega : 0<K)
  have pos : 0<(J:ℝ) := by exact_mod_cast j1
  have left := coarse_error J j1
  have right := fine_error q J s hs hq j1
  have rr : rowError (settings K q s) q s ≤ 3227/(J:ℝ)^2 := by
    change _+ _ ≤ _
    simpa only [settings,discretization,rowError,Nat.cast_mul,Nat.cast_pow,Nat.cast_ofNat,
      show 3227/(J:ℝ)^2=3221/(J:ℝ)^2+6/(J:ℝ)^2 by ring] using add_le_add left right
  have v := (mul_le_mul_of_nonneg_left rr (Nat.cast_nonneg m)).trans
    (mul_le_mul_of_nonneg_right (show (m:ℝ)≤K by exact_mod_cast hm) (by positivity))
  apply v.trans
  have id : (J:ℝ)^2=(K:ℝ)^32 := by dsimp [J,cutoff];push_cast;ring
  rw [id,tolerance]
  have big : (12908:ℝ)≤(K:ℝ)^7 := by
    have h : (64:ℝ)≤K := by exact_mod_cast hK
    calc
      _ ≤ (64:ℝ)^7 := by norm_num
      _ ≤ _ := pow_le_pow_left₀ (by norm_num) h _
  calc
    _ = (3227/(K:ℝ)^7) / (K:ℝ)^24 := by field_simp
    _ ≤ (1/4:ℝ)/(K:ℝ)^24 := by
      apply div_le_div_of_nonneg_right _ (by positivity)
      apply (div_le_iff₀ (by positivity)).mpr
      linarith
    _ = _ := by ring

open MeasureTheory BDDBasisMetric BDDCovariance BDDWalk BDDDescent
noncomputable section

/-- Full-radius BDD decoder with one explicitly tuned bounded-coin table. -/
theorem randomized_decoder (q n m b K L : ℕ) [NeZero q] (hq : 2≤q)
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
    (s : ℚ) (width : (s:ℝ)=α/C) :
    let T := settings K q s
    let O := finiteOracle q (m+b) K T D hr (α/C) (BDDFairCoins.tester q n m b A)
    (centers O d L target).real {ys | BDDFullRadius.answer D target d ys ≠ z} ≤ (sites n L:ℝ)/(K:ℝ)^4 := by
  intro T O
  have kp : 0<K := by omega
  have pos : 0<T.bins := pow_pos (pow_pos kp _) _
  apply randomized_full q n m b K L hq A hc ha hr hξ wr he he1 D smooth z target hd cap outer separation half hK hm ec
    warmFloor finalFloor fine hn budget axis adv T pos
  have hs : 0<(s:ℝ) := width ▸ div_pos ha (zero_lt_one.trans hc)
  rw [←width]
  exact tuned_quality q (m+b) K s (by exact_mod_cast hs) (by omega) hK (by omega)

end
end Frodo.Security.Lattice.BDDFiniteGaussian

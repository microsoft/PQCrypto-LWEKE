import SecurityProofs.Lattice.GaussianSampler.Integer

/-! A fixed-width integer implementation of Gaussian table preparation.
The second component counts executed word operations in the displayed loops.
Word multiplication and unsigned division are priced quadratically in the
word length, as in the schoolbook bit arithmetic model. -/
namespace Frodo.Security.Lattice.BDDFiniteGaussian
open Finset Figure5FiniteGaussian
set_option maxHeartbeats 650000
namespace WordSampler

abbrev Word (W : ℕ) := ZMod (2^W)

def powLoop (x : Word W) : ℕ → Word W × ℕ
  | 0 => (1,1)
  | k+1 => let (y,c) := powLoop x k; (y*x,c+1)

def factLoop (W : ℕ) : ℕ → Word W × ℕ
  | 0 => (1,1)
  | k+1 => let (y,c) := factLoop W k; (y*(k+1:ℕ),c+2)

def piLoop (d : Word W) : ℕ → Word W × ℕ
  | 0 => (0,1)
  | i+1 =>
    let (acc,c) := piLoop d i
    let (sg,t) := powLoop (-1:Word W) i
    let quotient := d.val / (2*i+1)
    (acc+sg*quotient,c+t+6)

theorem powLoop_value (x : Word W) (k : ℕ) : (powLoop x k).1 = x^k := by
  induction k with | zero => simp [powLoop] | succ k h => simpa only [powLoop,pow_succ] using congrArg (·*x) h

theorem powLoop_work (x : Word W) (k : ℕ) : (powLoop x k).2 = k+1 := by
  induction k with | zero => rfl | succ k h => simpa only [powLoop] using congrArg (·+1) h

theorem factLoop_value (W k : ℕ) : (factLoop W k).1 = k.factorial := by
  induction k with
  | zero => simp [factLoop]
  | succ k h => simp [factLoop,h,Nat.factorial_succ,mul_comm]

theorem factLoop_work (W k : ℕ) : (factLoop W k).2 = 2*k+1 := by
  induction k with | zero => rfl | succ k h => simp only [factLoop,h];omega

theorem piLoop_value (W D k : ℕ) (hD : D<2^W) :
    (piLoop (D:Word W) k).1 =
      ((∑ i ∈ range k, (-1:ℤ)^i*(D/(2*i+1):ℕ):ℤ):Word W) := by
  induction k with
  | zero => simp [piLoop]
  | succ k h =>
    simp only [piLoop,h,powLoop_value,Finset.sum_range_succ,Int.cast_add,Int.cast_mul,Int.cast_pow,
      Int.cast_neg,Int.cast_one,Int.cast_natCast,ZMod.val_natCast_of_lt hD]

theorem piLoop_work (d : Word W) (k : ℕ) : (piLoop d k).2 ≤ 1+k*(k+7) := by
  induction k with
  | zero => rfl
  | succ k h => simp only [piLoop,powLoop_work];nlinarith only [h]

/-- Constant part of the table calculation, shared by all cells. -/
def prepare (W H p N : ℕ) : Word W × Word W × ℕ :=
  let (d,c) := factLoop W (4*p+1)
  let (x,t) := piLoop d (2*p+1)
  (4*x, d*H*H*(N+1:ℕ),c+t+8)

theorem prepare_value (W H p N : ℕ) (hd : common p < 2^W) :
    (prepare W H p N).1 = (piNumer p:Word W) ∧
      (prepare W H p N).2.1 = (baseDen H p N:Word W) := by
  have ip : 0≤signedPi p := by
    have h : 0<(piTop p:ℝ) := Real.pi_pos.trans_le (piTop_bounds p).1
    have rr := (div_eq_iff (by exact_mod_cast (Nat.factorial_pos _).ne' : (common p:ℚ)≠0)).mp (signedPi_ratio p)
    have : 0≤(signedPi p:ℚ) := rr ▸ mul_nonneg (by exact_mod_cast h.le) (Nat.cast_nonneg _)
    exact_mod_cast this
  have np : ((piNumer p:ℕ):ℤ) = signedPi p := Int.toNat_of_nonneg ip
  simp only [prepare,factLoop_value]
  rw [←show common p=(4*p+1).factorial from rfl, piLoop_value W (common p) (2*p+1) hd]
  constructor
  · rw [←Int.cast_natCast (R:=Word W),np]
    simp [signedPi,common]
  · simp [prepare,baseDen,common,factLoop_value,pow_two,mul_assoc]

theorem prepare_work (W H p N : ℕ) : (prepare W H p N).2.2 ≤ 2*(4*p+1)+(2*p+1)*(2*p+8)+10 := by
  simp only [prepare,factLoop_work]
  have := piLoop_work (factLoop W (4*p+1)).1 (2*p+1)
  nlinarith

/-- Compute one table cell using two powers and a single unsigned division. -/
def cell (P D : Word W) (H N b e : ℕ) : ℕ × ℕ :=
  let d := (P*e*e:Word W).val
  let v := ((D.val-d:ℕ):Word W)
  let (u,cu) := powLoop v (N+1)
  let (l,cl) := powLoop D (N+1)
  let (t,ct) := powLoop (2:Word W) b
  ((t*u).val/(H*l:Word W).val,cu+cl+ct+10)

theorem cell_work (P D : Word W) (H N b e : ℕ) : (cell P D H N b e).2 = 2*N+b+15 := by
  simp only [cell,powLoop_work];omega

theorem cell_value (W H p N b : ℕ) (z : ℤ)
    (d : baseDen H p N < 2^W) (penalty : piNumer p*(endpoint z)^2 < 2^W)
    (top : 2^b*(baseDen H p N-piNumer p*(endpoint z)^2)^(N+1)<2^W)
    (bot : H*(baseDen H p N)^(N+1)<2^W) :
    (cell (piNumer p:Word W) (baseDen H p N:Word W) H N b (endpoint z)).1 = intCount H p N b z := by
  let u := baseDen H p N-piNumer p*(endpoint z)^2
  have dval : (piNumer p*endpoint z*endpoint z:Word W).val = piNumer p*(endpoint z)^2 := by
    simpa only [Nat.cast_mul,Nat.cast_pow,pow_two,mul_assoc] using ZMod.val_natCast_of_lt penalty
  simp only [cell,dval,ZMod.val_natCast_of_lt d,powLoop_value]
  change _ = 2^b*u^(N+1)/(H*(baseDen H p N)^(N+1))
  congr 1
  · simpa only [Nat.cast_mul,Nat.cast_pow,Nat.cast_ofNat] using (ZMod.val_natCast_of_lt top)
  · simpa only [Nat.cast_mul,Nat.cast_pow] using (ZMod.val_natCast_of_lt bot)

private theorem pi_bound (p : ℕ) : piNumer p ≤ 4*(2*p+1)*common p := by
  apply Int.toNat_le.mpr
  have h := (le_abs_self _).trans (partialPi_bound p (2*p+1))
  dsimp [signedPi]
  push_cast at h ⊢
  linarith only [h]

private theorem center_bound (r : ℕ) (i : Fin (2*r+1)) : endpoint (centers r i) ≤ r+1 := by
  have h := i.isLt
  change max ((i.val : ℤ) - r).natAbs (((i.val : ℤ) - r)+1).natAbs ≤ r+1
  omega

def operandBits (H p N b r : ℕ) :=
  (4*p+1)^2+(2*p+1)+2*(r+1)+4+baseBits H p N+(b+H)+baseBits H p N*(N+1)+1

private theorem parameters (H p N b r : ℕ) :
    let W := operandBits H p N b r
    common p < 2^W ∧ baseDen H p N < 2^W ∧
    ∀ i : Fin (2*r+1), let z := centers r i
      piNumer p*(endpoint z)^2 < 2^W ∧
      2^b*(baseDen H p N-piNumer p*(endpoint z)^2)^(N+1)<2^W ∧
      H*(baseDen H p N)^(N+1)<2^W := by
  intro W
  have lift {v e : ℕ} (h : v≤2^e) (he : e<W) : v<2^W :=
    h.trans_lt (pow_lt_pow_right₀ (by decide) he)
  refine ⟨lift (common_bits p) (by dsimp [W,operandBits];omega),
    lift (base_bits H p N) (by dsimp [W,operandBits];omega), ?_⟩
  intro i z
  have bound := power_bits H p N b z
  refine ⟨?_, lift bound.1 (by dsimp [W,operandBits];omega), lift bound.2 (by dsimp [W,operandBits];omega)⟩
  apply lift (e:=2+(2*p+1)+(4*p+1)^2+2*(r+1))
  · rw [pow_add 2 _ (2*(r+1)),pow_add 2 _ ((4*p+1)^2),pow_add 2 2 (2*p+1),
      mul_comm 2 (r+1),pow_mul]
    apply Nat.mul_le_mul
    · exact (pi_bound p).trans (Nat.mul_le_mul (Nat.mul_le_mul (by decide) (@Nat.lt_two_pow_self (2*p+1)).le) (common_bits p))
    · exact Nat.pow_le_pow_left ((center_bound r i).trans (@Nat.lt_two_pow_self (r+1)).le) _
  · dsimp [W,operandBits];omega

/-- Compute all cells from the shared word-level parameters. -/
def tableRun (H p N b r : ℕ) : List (ℤ × ℕ) × ℕ :=
  let W := operandBits H p N b r
  let (P,D,c) := prepare W H p N
  let rows := fun i : Fin (2*r+1) => cell P D H N b (endpoint (centers r i))
  (Figure5FiniteLookup.entries (centers r) (fun i => (rows i).1), c+∑ i, ((rows i).2+6))

theorem tableRun_correct (H p N b r : ℕ) (hH : 0<H) :
    (tableRun H p N b r).1 = table b r (lower H p N) := by
  rw [←intTable_correct H p N r b hH]
  let W := operandBits H p N b r
  obtain ⟨hd,hbase,all⟩ := parameters H p N b r
  have cal := prepare_value W H p N hd
  dsimp only [tableRun,intTable]
  change Figure5FiniteLookup.entries _ (fun i => (cell (prepare W H p N).1 (prepare W H p N).2.1 H N b _).1) = _
  simp only [cal.1,cal.2]
  congr 1
  funext i
  exact cell_value W H p N b _ hbase (all i).1 (all i).2.1 (all i).2.2

def tableOps (p N b r : ℕ) := 2*(4*p+1)+(2*p+1)*(2*p+8)+10 + (2*r+1)*(2*N+b+21)

/-- Total actual loop count including preparation and all table rows. -/
theorem table_work (H p N b r : ℕ) : (tableRun H p N b r).2 ≤ tableOps p N b r := by
  dsimp only [tableRun]
  simp only [cell_work,Finset.sum_const,Finset.card_univ,Fintype.card_fin,nsmul_eq_mul]
  have h := prepare_work (operandBits H p N b r) H p N
  dsimp [tableOps]
  exact Nat.add_le_add_right h _

/-- Schoolbook arithmetic cost with one quadratic word charge per instruction. -/
def tableBitCost (H p N b r : ℕ) := (tableRun H p N b r).2 * (operandBits H p N b r+1)^2

theorem table_bit_work (H p N b r : ℕ) :
    tableBitCost H p N b r ≤ tableOps p N b r*(operandBits H p N b r+1)^2 :=
  Nat.mul_le_mul_right _ (table_work H p N b r)

private theorem bits_bound {a k : ℕ} (ha : a ≤ 2^k) : bits a ≤ k+1 := by
  by_cases h : a=0
  · simp [h,bits,Nat.log2_zero]
  have hlt := (Nat.log2_lt h).2 (ha.trans_lt (pow_lt_pow_right₀ (by decide) (Nat.lt_succ_self k)))
  dsimp [bits]
  omega

theorem low_word_size (K : ℕ) : loBits (cutoff K) ≤ 192*bits K+1 := by
  apply bits_bound
  dsimp [cutoff]
  rw [←pow_mul,show 16*12=192 by decide,mul_comm 192,pow_mul]
  exact Nat.pow_le_pow_left (word_space K).le _

/-- The fine jitter takes only a number of fair bits linear in the binary
encoding lengths of the modulus and the supplied rational width. -/
theorem high_word_size (q : ℕ) (s : ℚ) (hq : 0<q) (hs : 0<s) :
    hiBits q s ≤ bits s.num.natAbs+bits q+bits s.den+1 := by
  let a := s.num.natAbs
  let d := s.den
  let e := bits a+bits q+bits d
  have den : 0<(d:ℚ) := by exact_mod_cast s.den_pos
  have den1 : 1≤(d:ℚ) := by exact_mod_cast s.den_pos
  have qp : 0<(q:ℚ) := by exact_mod_cast hq
  have q1 : 1≤(q:ℚ) := by exact_mod_cast hq
  have np : 0<(s.num:ℚ) := by
    rw [←div_pos_iff_of_pos_right den,s.num_div_den];exact hs
  have ni : 0<s.num := by exact_mod_cast np
  have eq : (a:ℚ)/(d:ℚ)=s := by
    rw [show (a:ℚ)=(s.num:ℚ) by simp [a,Nat.cast_natAbs,abs_of_pos np]]
    exact s.num_div_den
  have ap : 0<a := Int.natAbs_pos.mpr ni.ne'
  have a1 : 1≤(a:ℚ) := by exact_mod_cast ap
  have e₁ : a*q ≤ 2^e := by
    dsimp [e];rw [pow_add 2 _ (bits d),pow_add 2 (bits a) (bits q)]
    exact (Nat.mul_le_mul (word_space a).le (word_space q).le).trans (Nat.le_mul_of_pos_right _ (by positivity))
  have e₂ : d ≤ 2^e := by
    dsimp [e];rw [pow_add 2 _ (bits d)]
    exact (word_space d).le.trans (Nat.le_mul_of_pos_left _ (by positivity))
  apply bits_bound
  apply Nat.ceil_le.mpr
  apply max_le
  · calc
      s*q ≤ (a:ℚ)*q := by rw [←eq];exact mul_le_mul_of_nonneg_right (div_le_self (by positivity) den1) qp.le
      _ ≤ (2^e:ℕ) := by exact_mod_cast e₁
  · calc
      (s*q)⁻¹ = (d:ℚ)/((a:ℚ)*q) := by rw [←eq];simp only [div_eq_mul_inv,mul_inv,inv_inv];ring
      _ ≤ d := div_le_self den.le (one_le_mul_of_one_le_of_one_le a1 q1)
      _ ≤ (2^e:ℕ) := by exact_mod_cast e₂

/-- Every online comparison and subtraction sees at most b+1 count bits. -/
theorem count_le_word (H p N b : ℕ) (hp : 0<H) (z : ℤ) : intCount H p N b z ≤ 2^b := by
  apply Nat.div_le_of_le_mul
  rw [mul_comm (H*_)]
  apply Nat.mul_le_mul_left
  exact (Nat.pow_le_pow_left (Nat.sub_le _ _) _).trans (Nat.le_mul_of_pos_left _ hp)

theorem lookup_work (H p N b r : ℕ) (hH : 0<H) (u : Fin (2^b)) :
    Figure5FiniteGaussian.comparisons (tableRun H p N b r).1 u.val ≤ 2*r+1 := by
  rw [tableRun_correct H p N b r hH]
  exact online_bound .. 

/-- An explicit polynomial bounding the entire precomputed table's bit cost. -/
def setupPolynomial (K : ℕ) :=
  let U := K^192+1
  tableOps U U U U*(operandBits U U U U U+1)^2

theorem tuned_table_bit_work (K q : ℕ) (s : ℚ) (hK : 1≤K) :
    let T := settings K q s
    tableBitCost T.bins T.piSteps T.order T.coinBits T.radius ≤ setupPolynomial K := by
  intro T
  let U := K^192+1
  have lo : bits (K^192) ≤ U := Nat.succ_le_succ (Nat.log2_le_self _)
  have h160 : K^160 ≤ U := (pow_le_pow_right₀ hK (by decide : 160≤192)).trans (Nat.le_succ _)
  have h144 : K^144 ≤ U := (pow_le_pow_right₀ hK (by decide : 144≤192)).trans (Nat.le_succ _)
  obtain ⟨r,pi,ord,b⟩ := setup_shape K q s
  have hh : T.bins = K^144 := by change (K^16)^9=K^144;rw [←pow_mul]
  apply (table_bit_work ..).trans
  change tableOps T.piSteps T.order T.coinBits T.radius*(operandBits T.bins T.piSteps T.order T.coinBits T.radius+1)^2 ≤ _
  rw [show T.piSteps=_ from pi,show T.order=_ from ord, show T.coinBits=_ from b,show T.radius=_ from r,hh]
  change _ ≤ tableOps U U U U*(operandBits U U U U U+1)^2
  dsimp [tableOps,operandBits,baseBits]
  gcongr

end WordSampler
end Frodo.Security.Lattice.BDDFiniteGaussian

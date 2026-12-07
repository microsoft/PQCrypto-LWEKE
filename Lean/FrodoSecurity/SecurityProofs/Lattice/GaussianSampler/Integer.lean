import SecurityProofs.Lattice.GaussianSampler.Tuned

/-! Integer arithmetic for preparing the finite Gaussian table. A common
factorial denominator clears all Leibniz terms at once. The denominator
and the powers in a count admit polynomial bit-length bounds. -/
namespace Frodo.Security.Lattice.BDDFiniteGaussian
open Finset Figure5FiniteGaussian
set_option maxHeartbeats 450000

/-- Rounding in rational arithmetic returns exactly the mathematical label. -/
theorem label_correct (q : ℕ) (offset s : ℚ) (H p N r b j : ℕ)
    (w : Fin (2^b)) (u : Fin (2^j)) :
    label q offset s H p N r b j w u =
      discretize q ((offset:ℝ) + (s:ℝ)*(sampleCode H p N r b j w u:ℝ)/(H*2^j)) := by
  unfold label discretize scalar
  rw [round_eq, ←Rat.floor_cast (α:=ℝ)]
  push_cast
  rfl

def common (p : ℕ) := (4*p+1).factorial

def signedPi (p : ℕ) : ℤ :=
  4 * ∑ i ∈ range (2*p+1),(-1:ℤ)^i * (common p / (2*i+1):ℕ)

theorem signedPi_ratio (p : ℕ) : (signedPi p:ℚ)/(common p) = piTop p := by
  have hp : 0<(common p:ℚ) := by exact_mod_cast Nat.factorial_pos _
  apply (div_eq_iff hp.ne').mpr
  unfold signedPi piTop
  simp only [Int.cast_mul,Int.cast_pow,Int.cast_ofNat,Int.cast_neg,Int.cast_one,Int.cast_sum,Int.cast_natCast]
  rw [mul_assoc, Finset.sum_mul]
  congr 1
  apply Finset.sum_congr rfl
  intro i hi
  have hi' := Finset.mem_range.mp hi
  have dvd : (2*i+1) ∣ common p := Nat.dvd_factorial (by omega) (by omega)
  have eq : ((common p / (2*i+1):ℕ):ℚ)*(2*i+1) = common p := by exact_mod_cast Nat.div_mul_cancel dvd
  have ni : 0<(2*(i:ℚ)+1) := by positivity
  field_simp
  exact eq

def piNumer (p : ℕ) := (signedPi p).toNat

theorem pi_ratio (p : ℕ) : (piNumer p:ℚ)/(common p) = piTop p := by
  have hp : 0<(common p:ℚ) := by exact_mod_cast Nat.factorial_pos _
  have piPos : 0<(piTop p:ℝ) := Real.pi_pos.trans_le (piTop_bounds p).1
  have ratio := signedPi_ratio p
  have h : 0<(signedPi p:ℚ) := by
    rw [←div_pos_iff_of_pos_right hp,ratio]
    exact_mod_cast piPos
  have ip : 0≤signedPi p := by exact_mod_cast h.le
  have eq : ((piNumer p:ℕ):ℤ)=signedPi p := Int.toNat_of_nonneg ip
  have eq' := congrArg (fun z:ℤ => (z:ℚ)) eq
  push_cast at eq'
  rw [eq',ratio]

/-- Positive integer denominator of the base of the exponential enclosure. -/
def baseDen (H p N : ℕ) := common p*H^2*(N+1)

def endpoint (z : ℤ) : ℕ := max z.natAbs (z+1).natAbs

def intCount (H p N b : ℕ) (z : ℤ) : ℕ :=
  let den := baseDen H p N
  let num := den - piNumer p*(endpoint z)^2
  (2^b*num^(N+1))/(H*den^(N+1))

theorem intCount_correct (H p N b : ℕ) (hH : 0<H) (z : ℤ) :
    intCount H p N b z = ⌊(2:ℚ)^b * lower H p N z⌋₊ := by
  let D := baseDen H p N
  let E := endpoint z
  let P := piNumer p
  have hp : 0<(common p:ℚ) := by exact_mod_cast Nat.factorial_pos _
  have hh : 0<(H:ℚ) := by exact_mod_cast hH
  have hn : 0<((N:ℚ)+1) := by positivity
  have hd : 0<(D:ℚ) := by dsimp [D,baseDen];push_cast;positivity
  have endeq : (E:ℚ) = max |(z:ℚ)| |(z:ℚ)+1| := by simp [E,endpoint,Nat.cast_natAbs]
  have divEq : (piTop p)*(E/H:ℚ)^2/(N+1) = (P*E^2:ℚ)/D := by
    rw [←pi_ratio p]
    dsimp [P,D,baseDen];push_cast;field_simp
  have subeq : ((D-P*E^2:ℕ):ℚ)/(D:ℚ) = max 0 (1-(P*E^2:ℚ)/D) := by
    by_cases h : P*E^2 ≤ D
    · have hq : (P*E^2:ℚ) ≤ D := by exact_mod_cast h
      rw [Nat.cast_sub h];push_cast
      rw [max_eq_right (sub_nonneg.mpr ((div_le_one hd).mpr hq))]
      field_simp
    · have hq : (D:ℚ) ≤ P*E^2 := by exact_mod_cast (Nat.le_of_not_ge h)
      rw [Nat.sub_eq_zero_of_le (by omega),Nat.cast_zero,zero_div,max_eq_left (sub_nonpos.mpr ((one_le_div hd).mpr hq))]
  have envelope : lower H p N z = (((D-P*E^2:ℕ):ℚ)/D)^(N+1)/H := by
    unfold lower density Figure5GaussianRect.expLower
    rw [←endeq]
    push_cast
    rw [divEq,subeq]
  rw [envelope]
  have eq' : (2:ℚ)^b * (((D-P*E^2:ℕ):ℚ)/D)^(N+1)/H =
      ((2^b*(D-P*E^2)^(N+1):ℕ):ℚ)/((H*D^(N+1):ℕ):ℚ) := by
    push_cast
    rw [div_pow, ← mul_div_assoc, div_div, mul_comm ((D:ℚ)^(N+1)) (H:ℚ)]
  rw [←mul_div_assoc, eq', Rat.natFloor_natCast_div_natCast]
  rfl

def intTable (H p N r b : ℕ) : List (ℤ × ℕ) :=
  Figure5FiniteLookup.entries (centers r) (fun i => intCount H p N b (centers r i))

theorem intTable_correct (H p N r b : ℕ) (hH : 0<H) :
    intTable H p N r b = table b r (lower H p N) := by
  unfold intTable table
  congr 1
  funext i
  exact intCount_correct H p N b hH _

/-- Every partial sum in the common-denominator computation is small. -/
theorem partialPi_bound (p k : ℕ) :
    |∑ i ∈ range k, (-1:ℤ)^i * (common p / (2*i+1):ℕ)| ≤ k*(common p:ℤ) := by
  calc
    _ ≤ ∑ i ∈ range k, |(-1:ℤ)^i * (common p / (2*i+1):ℕ)| := abs_sum_le_sum_abs _ _
    _ ≤ ∑ _ ∈ range k, (common p:ℤ) := by
      apply sum_le_sum
      intro i _
      simp only [abs_mul,abs_pow,abs_neg,abs_one,one_pow,one_mul,abs_of_nonneg (Int.natCast_nonneg _)]
      exact_mod_cast Nat.div_le_self (common p) (2*i+1)
    _ = _ := by simp

/-- Bit exponent bounding the common denominator of the power base. -/
def baseBits (H p N : ℕ) := (4*p+1)^2+H*2+(N+1)

theorem common_bits (p : ℕ) : common p ≤ 2^((4*p+1)^2) := by
  let d := 4*p+1
  calc
    common p ≤ d^d := Nat.factorial_le_pow d
    _ ≤ (2^d)^d := Nat.pow_le_pow_left (@Nat.lt_two_pow_self d).le d
    _ = 2^(d^2) := by rw [←pow_mul,pow_two]

theorem base_bits (H p N : ℕ) : baseDen H p N ≤ 2^baseBits H p N := by
  dsimp [baseDen,baseBits]
  rw [pow_add,pow_add,pow_mul]
  exact Nat.mul_le_mul (Nat.mul_le_mul (common_bits p) (Nat.pow_le_pow_left (@Nat.lt_two_pow_self H).le _)) (@Nat.lt_two_pow_self (N+1)).le

/-- Public bit exponents for the numerator and denominator of the final division. -/
theorem power_bits (H p N b : ℕ) (z : ℤ) :
    let D := baseDen H p N
    let A := D - piNumer p*(endpoint z)^2
    2^b*A^(N+1) ≤ 2^(b+baseBits H p N*(N+1)) ∧
      H*D^(N+1) ≤ 2^(H+baseBits H p N*(N+1)) := by
  intro D A
  have den : D≤2^baseBits H p N := base_bits H p N
  have power : D^(N+1) ≤ 2^(baseBits H p N*(N+1)) := by
    rw [pow_mul]
    exact Nat.pow_le_pow_left den _
  constructor
  · rw [pow_add 2 b (baseBits H p N*(N+1))]
    exact Nat.mul_le_mul_left _ ((Nat.pow_le_pow_left (Nat.sub_le _ _) _).trans power)
  · rw [pow_add 2 H (baseBits H p N*(N+1))]
    exact Nat.mul_le_mul (@Nat.lt_two_pow_self H).le power

/-- The fixed-order table uses polynomially many centers and Leibniz terms. -/
theorem setup_shape (K q : ℕ) (s : ℚ) :
    let T := settings K q s
    T.radius=K^160 ∧ T.piSteps=K^144 ∧ T.order=K^144 ∧ T.coinBits=bits (K^192) := by
  dsimp [settings,cutoff,coarse,loBits]
  simp only [←pow_mul]
  constructor
  · convert (pow_add K 16 144).symm using 1
  · simp

end Frodo.Security.Lattice.BDDFiniteGaussian

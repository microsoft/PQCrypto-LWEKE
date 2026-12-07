import SecurityProofs.Lattice.GaussianSampler.BitTable

/-! Bit-step bound for looking up the coarse cell and adding the independent
fine jitter. Lookup accepts the table produced by the verified bit compiler. -/
namespace Frodo.Security.Lattice.BDDFiniteGaussian.WordSampler.Binary
open Figure5FiniteLookup Figure5FiniteGaussian
set_option maxHeartbeats 450000

def lookup (W R : ℕ) : List (ℤ × ℕ) → ℕ → ℤ × ℕ
  | [], _ => (0,1)
  | (z,v)::rest,x =>
    let (ok,d,c) := subtract W x v
    if ok then let (out,t) := lookup W R rest d; (out,t+c+R+5)
    else (z,c+R+5)

theorem lookup_value (W R : ℕ) (xs : List (ℤ × ℕ)) (x : ℕ) (hx : x<2^W)
    (hw : ∀ v∈xs,v.2<2^W) : (lookup W R xs x).1=pick xs x := by
  induction xs generalizing x with
  | nil => rfl
  | cons a xs ih =>
    obtain ⟨z,v⟩ := a
    have lv : v<2^W := hw (z,v) (by simp)
    have sub := sub_value W x v hx lv
    by_cases h : v≤x
    · simp only [lookup,sub.1,decide_eq_true h,if_true,sub.2 h,pick,not_lt.mpr h,if_false]
      exact ih _ (Nat.lt_of_le_of_lt (Nat.sub_le _ _) hx) (fun v hv => hw _ (by simp [hv]))
    · simp [lookup,sub.1,h,pick,lt_of_not_ge h]

theorem lookup_cost (W R : ℕ) (xs : List (ℤ × ℕ)) (x : ℕ) :
    (lookup W R xs x).2 ≤ 1+xs.length*(12*W+R+9) := by
  induction xs generalizing x with
  | nil => simp [lookup]
  | cons a xs ih =>
    obtain ⟨z,v⟩ := a
    simp only [lookup,sub_cost,List.length_cons]
    split
    · have := ih (subtract W x v).2.1;nlinarith
    · nlinarith

private theorem picked (xs : List (ℤ × ℕ)) (x r : ℕ) (h : ∀ v∈xs,v.1.natAbs≤r) : (pick xs x).natAbs≤r := by
  induction xs generalizing x with
  | nil => simp [pick]
  | cons a xs ih =>
    obtain ⟨z,v⟩ := a
    simp only [pick];split
    · exact h (z,v) (by simp)
    · exact ih _ (fun v hv => h _ (by simp [hv]))

/-- Append the j-bit sub-bin word to the signed bin index. -/
def joinCode (R j : ℕ) (z : ℤ) (u : Fin (2^j)) : ℤ × ℕ :=
  let W := R+j+1
  let top := z.natAbs <<< j
  if z<0 then
    let (_,v,c) := subtract W top u.val
    (-(v:ℤ),c+W+2)
  else
    let (v,c) := addBits W top u.val 0
    ((v:ℤ),c+W+2)

theorem join_value (R j : ℕ) (z : ℤ) (u : Fin (2^j)) (hz : z.natAbs<2^R) :
    (joinCode R j z u).1=z*(2:ℤ)^j+u.val := by
  let W := R+j+1
  let t := z.natAbs <<< j
  have top : t<2^W := by
    have h := Nat.mul_lt_mul_of_pos_right hz (by positivity : 0<2^j)
    dsimp [W,t];rw [Nat.shiftLeft_eq,←pow_add] at *
    exact h.trans_le (Nat.pow_le_pow_right (by decide) (by omega))
  have uv : u.val<2^W := u.isLt.trans_le (Nat.pow_le_pow_right (by decide) (by dsimp [W];omega))
  by_cases h : z<0
  · have nz : 0<z.natAbs := Int.natAbs_pos.mpr h.ne
    have hu : u.val≤t := u.isLt.le.trans (by dsimp [t];rw [Nat.shiftLeft_eq];exact Nat.le_mul_of_pos_left _ nz)
    have v := (sub_value W t u.val top uv).2 hu
    simp only [joinCode,if_pos h]
    change -((subtract W t u.val).2.1:ℤ) = _
    rw [v,Nat.cast_sub hu]
    rw [show t = z.natAbs * 2^j from Nat.shiftLeft_eq _ _]
    push_cast
    rw [abs_of_neg h];ring
  · have v := add_value W t u.val 0 top uv (by decide)
    simp only [joinCode,if_neg h]
    change ((addBits W t u.val 0).1:ℤ) = _
    rw [v,Nat.add_zero]
    rw [show t = z.natAbs * 2^j from Nat.shiftLeft_eq _ _]
    push_cast
    rw [abs_of_nonneg (le_of_not_gt h)]

theorem join_cost (R j : ℕ) (z : ℤ) (u : Fin (2^j)) :
    (joinCode R j z u).2 ≤ 13*(R+j+1)+6 := by
  simp only [joinCode];split <;> simp only [sub_cost,add_cost] <;> omega

def drawBits (r b j : ℕ) (t : List (ℤ × ℕ)) (w : Fin (2^b)) (u : Fin (2^j)) : ℤ × ℕ :=
  let (z,c) := lookup (b+1) (bits r) t w.val
  let (v,d) := joinCode (bits r) j z u
  (v,c+d)

def drawBudget (r b j : ℕ) := 1+(2*r+1)*(12*(b+1)+bits r+9) + 13*(bits r+j+1)+6

/-- With the compiled table loaded, both value and bit complexity hold
for every random tape, including the fallback outcome. -/
theorem draw_verified (H p N r b j : ℕ) (hH : 0<H) (w : Fin (2^b)) (u : Fin (2^j)) :
    let t := (bitTable H p N b r).1
    (drawBits r b j t w u).1=sampleCode H p N r b j w u ∧
      (drawBits r b j t w u).2 ≤ drawBudget r b j := by
  intro t
  have eq : t=intTable H p N r b := (table_refines H p N b r).1.trans
    ((tableRun_correct H p N b r hH).trans (intTable_correct H p N r b hH).symm)
  have len : t.length=2*r+1 := by simp [eq,intTable,entries]
  have wv : ∀ v∈t,v.2<2^(b+1) := by
    rw [eq];intro v h
    obtain ⟨i,hi⟩ := List.mem_ofFn.mp h
    subst v
    exact (count_le_word H p N b hH _).trans_lt (pow_lt_pow_right₀ (by decide) (by omega))
  have rz : ∀ v∈t,v.1.natAbs≤r := by
    rw [eq];intro v h
    obtain ⟨i,hi⟩ := List.mem_ofFn.mp h
    subst v
    have h := i.isLt
    change ((i.val : ℤ) - r).natAbs ≤ r
    omega
  have lk := lookup_value (b+1) (bits r) t w.val (w.isLt.trans_le (Nat.pow_le_pow_right (by decide) (by omega))) wv
  have ok := (picked t w.val r rz).trans_lt (word_space r)
  constructor
  · dsimp only [drawBits]
    rw [lk,join_value _ _ _ _ ok,eq,intTable_correct H p N r b hH];rfl
  · dsimp only [drawBits,drawBudget]
    have c := lookup_cost (b+1) (bits r) t w.val
    rw [len] at c
    exact (Nat.add_le_add c (join_cost _ _ _ _)).trans_eq (by omega)

/-- Worst-case online bit cost after setup, polynomial in K and the encoded
length of the rational width and modulus. -/
def onlinePolynomial (K encoding : ℕ) :=
  let r := K^160
  1+(2*r+1)*(12*(K^192+2)+(r+1)+9) + 13*((r+1)+encoding+1)+6

theorem tuned_draw_cost (K q : ℕ) (s : ℚ) (hq : 0<q) (hs : 0<s) :
    let T := settings K q s
    drawBudget T.radius T.coinBits T.extraBits ≤
      onlinePolynomial K (bits s.num.natAbs + bits q + bits s.den + 1) := by
  intro T
  obtain ⟨hr,_,_,hb⟩ := setup_shape K q s
  have bj := high_word_size q s hq hs
  have left : bits (K^192) ≤ K^192+1 := Nat.succ_le_succ (Nat.log2_le_self _)
  have center : bits (K^160) ≤ K^160+1 := Nat.succ_le_succ (Nat.log2_le_self _)
  dsimp only [drawBudget,onlinePolynomial]
  rw [show T.radius=_ from hr,show T.coinBits=_ from hb]
  change 1+(2*K^160+1)*(12*(bits (K^192)+1)+bits (K^160)+9)+13*(bits (K^160)+hiBits q s+1)+6 ≤ _
  rw [show K^192+2=(K^192+1)+1 by omega]
  gcongr

noncomputable def binaryCoins (H p N r b j : ℕ) : PMF ℤ :=
  let t := (bitTable H p N b r).1
  (PMF.uniformOfFintype (Fin (2^b))).bind fun w =>
    (PMF.uniformOfFintype (Fin (2^j))).map (fun u => (drawBits r b j t w u).1)

theorem binary_law (H p N r b j : ℕ) (hH : 0<H) :
    binaryCoins H p N r b j = coins H p N r b j := by
  unfold binaryCoins coins
  simp only [(draw_verified H p N r b j hH _ _).1]

end Frodo.Security.Lattice.BDDFiniteGaussian.WordSampler.Binary

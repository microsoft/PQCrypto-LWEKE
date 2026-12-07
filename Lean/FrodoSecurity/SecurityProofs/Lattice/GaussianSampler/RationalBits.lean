import SecurityProofs.Lattice.GaussianSampler.Binary

/-! Signed exact arithmetic for the rational decoder. An intermediate
fraction may have an unreduced positive denominator. Carry, comparison,
multiplication and floor division use the verified digit algorithms. -/
namespace Frodo.Security.Lattice.BDDFiniteGaussian.WordSampler.Binary.RatBits
set_option maxHeartbeats 650000
set_option maxRecDepth 4500

def diff (W a b : ℕ) : ℤ × ℕ :=
  let (ok,v,c) := subtract W a b
  if ok then ((v:ℤ),c+W+1)
  else let (_,u,t) := subtract W b a; (-(u:ℤ),c+t+W+1)

theorem diff_value (W a b : ℕ) (ha : a<2^W) (hb : b<2^W) : (diff W a b).1=(a:ℤ)-b := by
  have s := sub_value W a b ha hb
  by_cases h : b≤a
  · simp [diff,s.1,s.2 h,h,Nat.cast_sub h]
  · have t := (sub_value W b a hb ha).2 (Nat.le_of_not_ge h)
    simp [diff,s.1,h,t,Nat.cast_sub (Nat.le_of_not_ge h)]

theorem diff_cost (W a b : ℕ) : (diff W a b).2≤25*W+9 := by
  simp only [diff];split <;> simp only [sub_cost] <;> omega

def plus (W : ℕ) (x y : ℤ) : ℤ × ℕ :=
  let (p,c) := addBits W x.toNat y.toNat 0
  let (m,t) := addBits W (-x).toNat (-y).toNat 0
  let (a,v) := diff (W+1) p m
  (a,c+t+v+4)

theorem plus_value (W : ℕ) (x y : ℤ) (hx : x.natAbs<2^W) (hy : y.natAbs<2^W) :
    (plus W x y).1=x+y := by
  have p := add_value W x.toNat y.toNat 0 (by omega) (by omega) (by decide)
  have m := add_value W (-x).toNat (-y).toNat 0 (by omega) (by omega) (by decide)
  simp only [plus,p,m,Nat.add_zero]
  rw [diff_value (W+1) _ _ (by rw [pow_succ];omega) (by rw [pow_succ];omega)]
  push_cast
  omega

theorem plus_cost (W : ℕ) (x y : ℤ) : (plus W x y).2≤41*W+40 := by
  simp only [plus,add_cost]
  have := diff_cost (W+1) (addBits W x.toNat y.toNat 0).1 (addBits W (-x).toNat (-y).toNat 0).1
  omega

def times (W : ℕ) (x y : ℤ) : ℤ × ℕ :=
  let (v,c) := mulBits W x.natAbs W y.natAbs
  (if (x<0) ≠ (y<0) then -(v:ℤ) else (v:ℤ), c+2*W+3)

theorem times_value (W : ℕ) (x y : ℤ) (hx : x.natAbs<2^W) (hy : y.natAbs<2^W) :
    (times W x y).1=x*y := by
  have h := mul_value W x.natAbs W y.natAbs hx le_rfl hy
  by_cases xx : x<0 <;> by_cases yy : y<0 <;>
    simp [times,h,xx,yy,abs_of_neg,abs_of_nonneg,le_of_not_gt, *]

theorem times_cost (W : ℕ) (x y : ℤ) : (times W x y).2≤32*(W+1)^2 := by
  simp only [times];nlinarith [mul_cost W x.natAbs W y.natAbs]

def floorDiv (W : ℕ) (x : ℤ) (d : ℕ) : ℤ × ℕ :=
  match x with
  | .ofNat a => let (q,_,c) := divBits W d W a; ((q:ℤ),c+W+1)
  | .negSucc a => let (q,_,c) := divBits W d W a; (.negSucc q,c+W+1)

theorem floorDiv_value (W : ℕ) (x : ℤ) (d : ℕ) (hd : 0<d) (hx : x.natAbs<2^W) (hw : d<2^W) :
    (floorDiv W x d).1 = x/(d:ℤ) := by
  cases d with
  | zero => omega
  | succ d =>
    cases x with
    | ofNat a => exact congrArg Int.ofNat (div_value W (d+1) W a hd hw hx)
    | negSucc a =>
      have hp : a<2^W := by change a+1<2^W at hx;omega
      exact congrArg Int.negSucc (div_value W (d+1) W a hd hw hp)

theorem floorDiv_cost (W : ℕ) (x : ℤ) (d : ℕ) : (floorDiv W x d).2≤32*(W+1)^2 := by
  cases x <;> simp only [floorDiv,div_cost] <;> nlinarith

structure Raw where
  num : ℤ
  den : ℕ
  deriving DecidableEq, Repr

def Raw.value (x : Raw) : ℚ := (x.num:ℚ)/x.den

def Raw.Fits (x : Raw) (w : ℕ) : Prop := 0<x.den ∧ x.num.natAbs≤2^w ∧ x.den≤2^w

def Raw.neg (x : Raw) : Raw := ⟨-x.num,x.den⟩

def Raw.inverse (x : Raw) : Raw :=
  if x.num=0 then ⟨0,1⟩ else ⟨if x.num<0 then -(x.den:ℤ) else x.den,x.num.natAbs⟩

theorem Raw.neg_value (x : Raw) : x.neg.value = -x.value := by simp [Raw.neg,Raw.value,neg_div]

theorem Raw.neg_fits {x : Raw} (h : x.Fits w) : x.neg.Fits w := by simpa [Raw.Fits,Raw.neg] using h

theorem Raw.inverse_value (x : Raw) : x.inverse.value = x.value⁻¹ := by
  by_cases z : x.num=0
  · simp [Raw.inverse,Raw.value,z]
  · by_cases h : x.num<0
    · simp [Raw.inverse,Raw.value,z,h,Nat.cast_natAbs,abs_of_neg (show (x.num:ℚ)<0 by exact_mod_cast h),inv_div]
    · simp [Raw.inverse,Raw.value,z,h,Nat.cast_natAbs,abs_of_nonneg (show 0≤(x.num:ℚ) by exact_mod_cast (le_of_not_gt h)),inv_div]

theorem Raw.inverse_fits (x : Raw) (h : x.Fits w) : x.inverse.Fits w := by
  by_cases z : x.num=0
  · simp [Raw.Fits,Raw.inverse,z,Nat.one_le_two_pow]
  · have p := Int.natAbs_pos.mpr z
    by_cases n : x.num<0 <;> simpa [Raw.Fits,Raw.inverse,z,n] using And.intro p (And.intro h.2.2 h.2.1)

inductive Arith | add | sub | mul | div deriving DecidableEq, Repr

def Arith.value (o : Arith) (x y : ℚ) :=
  match o with | .add => x+y | .sub => x-y | .mul => x*y | .div => x/y

def addRaw (W : ℕ) (x y : Raw) : Raw × ℕ :=
  let (a,c) := times W x.num y.den
  let (b,t) := times W y.num x.den
  let (n,v) := plus W a b
  let (d,l) := mulBits W x.den W y.den
  (⟨n,d⟩,c+t+v+l+8)

def mulRaw (W : ℕ) (x y : Raw) : Raw × ℕ :=
  let (n,c) := times W x.num y.num
  let (d,t) := mulBits W x.den W y.den
  (⟨n,d⟩,c+t+6)

def calculate (w v : ℕ) (o : Arith) (x y : Raw) : Raw × ℕ :=
  let W := w+v+3
  match o with
  | .add => addRaw W x y
  | .sub => addRaw W x y.neg
  | .mul => mulRaw W x y
  | .div => let (a,c) := mulRaw W x y.inverse; (a,c+W+3)

private theorem input {a w v : ℕ} (h : a≤2^w) : a<2^(w+v+3) :=
  h.trans_lt (pow_lt_pow_right₀ (by decide) (by omega))

private theorem input' {a w v : ℕ} (h : a≤2^v) : a<2^(w+v+3) :=
  h.trans_lt (pow_lt_pow_right₀ (by decide) (by omega))

private theorem mixed {a b w v : ℕ} (h : a≤2^w) (k : b≤2^v) : a*b≤2^(w+v) := by
  rw [pow_add];exact Nat.mul_le_mul h k

theorem addRaw_spec {x y : Raw} (hx : x.Fits w) (hy : y.Fits v) :
    (addRaw (w+v+3) x y).1=⟨x.num*y.den+y.num*x.den,x.den*y.den⟩ := by
  let W := w+v+3
  have x0 : x.num.natAbs<2^W := input hx.2.1
  have x1 : x.den<2^W := input hx.2.2
  have y0 : y.num.natAbs<2^W := input' hy.2.1
  have y1 : y.den<2^W := input' hy.2.2
  have cross := mixed hx.2.1 hy.2.2
  have cross' := mixed hx.2.2 hy.2.1
  have pad : 2^(w+v)<2^W := pow_lt_pow_right₀ (by decide) (by dsimp [W];omega)
  dsimp only [addRaw]
  rw [times_value W _ _ x0 (by simpa using y1),times_value W _ _ y0 (by simpa using x1),
    plus_value W _ _ (by simpa [Int.natAbs_mul] using cross.trans_lt pad)
      (by simpa [Int.natAbs_mul,mul_comm] using cross'.trans_lt pad),mul_value W _ _ _ x1 le_rfl y1]

theorem mulRaw_spec {x y : Raw} (hx : x.Fits w) (hy : y.Fits v) :
    (mulRaw (w+v+3) x y).1=⟨x.num*y.num,x.den*y.den⟩ := by
  dsimp [mulRaw]
  rw [times_value _ _ _ (input hx.2.1) (input' hy.2.1),mul_value _ _ _ _ (input hx.2.2) le_rfl (input' hy.2.2)]

private theorem add_sem {x y : Raw} (hx : x.Fits w) (hy : y.Fits v) :
    let z := (addRaw (w+v+3) x y).1
    z.value=x.value+y.value ∧ z.Fits (w+v+1) := by
  rw [addRaw_spec hx hy]
  dsimp only [Raw.value,Raw.Fits];push_cast
  constructor
  · field_simp [(by exact_mod_cast hx.1.ne' : (x.den:ℚ)≠0),(by exact_mod_cast hy.1.ne' : (y.den:ℚ)≠0)]
  · have h₁ := mixed hx.2.1 hy.2.2
    have h₂ := mixed hx.2.2 hy.2.1
    have h₃ := mixed hx.2.2 hy.2.2
    have t := Int.natAbs_add_le (x.num*y.den) (y.num*x.den)
    simp only [Int.natAbs_mul,Int.natAbs_natCast] at t
    rw [pow_succ]
    exact ⟨Nat.mul_pos hx.1 hy.1,by rw [mul_comm y.num.natAbs x.den] at t;omega,by omega⟩

private theorem mul_sem {x y : Raw} (hx : x.Fits w) (hy : y.Fits v) :
    let z := (mulRaw (w+v+3) x y).1
    z.value=x.value*y.value ∧ z.Fits (w+v+1) := by
  rw [mulRaw_spec hx hy]
  dsimp only [Raw.value,Raw.Fits];push_cast
  have a := mixed hx.2.1 hy.2.1
  have b := mixed hx.2.2 hy.2.2
  constructor
  · ring
  · rw [Int.natAbs_mul,pow_succ]
    exact ⟨Nat.mul_pos hx.1 hy.1,by omega,by omega⟩

theorem calc_correct (w v : ℕ) (o : Arith) (x y : Raw) (hx : x.Fits w) (hy : y.Fits v) :
    let z := (calculate w v o x y).1
    z.value=o.value x.value y.value ∧ z.Fits (w+v+1) := by
  cases o with
  | add => exact add_sem hx hy
  | sub => simpa [calculate,Arith.value,Raw.neg_value,sub_eq_add_neg] using add_sem hx (Raw.neg_fits hy)
  | mul => exact mul_sem hx hy
  | div => simpa [calculate,Arith.value,Raw.inverse_value,div_eq_mul_inv] using mul_sem hx (y.inverse_fits hy)

theorem calc_cost (w v : ℕ) (o : Arith) (x y : Raw) :
    (calculate w v o x y).2≤160*(w+v+4)^2 := by
  let W := w+v+3
  have a (x y : Raw) : (addRaw W x y).2≤150*(W+1)^2 := by
    dsimp only [addRaw]
    nlinarith only [times_cost W x.num y.den,times_cost W y.num x.den,
      plus_cost W (times W x.num y.den).1 (times W y.num x.den).1,mul_cost W x.den W y.den]
  have m (x y : Raw) : (mulRaw W x y).2≤100*(W+1)^2 := by
    dsimp only [mulRaw]
    nlinarith only [times_cost W x.num y.num,mul_cost W x.den W y.den]
  cases o with
  | add => exact (a x y).trans (Nat.mul_le_mul_right _ (by decide))
  | sub => exact (a x y.neg).trans (Nat.mul_le_mul_right _ (by decide))
  | mul => exact (m x y).trans (Nat.mul_le_mul_right _ (by decide))
  | div =>
    change (mulRaw W x y.inverse).2+W+3≤160*(W+1)^2
    exact (Nat.add_le_add_right (Nat.add_le_add_right (m x y.inverse) W) 3).trans (by nlinarith)

def less (w v : ℕ) (x y : Raw) : Bool × ℕ :=
  let (z,c) := calculate w v .sub x y
  (decide (z.num<0),c+w+v+3)

theorem less_correct (w v : ℕ) (x y : Raw) (hx : x.Fits w) (hy : y.Fits v) :
    (less w v x y).1 = decide (x.value<y.value) := by
  let z := (calculate w v .sub x y).1
  obtain ⟨val,fit⟩ := calc_correct w v .sub x y hx hy
  have dp : 0<(z.den:ℚ) := by exact_mod_cast fit.1
  have h : z.num<0 ↔ x.value<y.value := by
    calc
      z.num<0 ↔ (z.num:ℚ)/z.den<0 := by rw [div_lt_iff₀ dp,zero_mul,Int.cast_lt_zero]
      _ ↔ x.value-y.value<0 := by change z.value<0 ↔ _;rw [show z.value=x.value-y.value from val]
      _ ↔ _ := sub_neg
  change decide (z.num<0)=_
  by_cases a : z.num<0
  · simp [a,h.mp a]
  · simp [a,mt h.mpr a]

theorem less_cost (w v : ℕ) (x y : Raw) : (less w v x y).2≤162*(w+v+4)^2 := by
  dsimp only [less];nlinarith only [calc_cost w v .sub x y]

def floorRaw (w : ℕ) (x : Raw) := floorDiv (w+1) x.num x.den

theorem floor_correct (w : ℕ) (x : Raw) (hx : x.Fits w) : (floorRaw w x).1=⌊x.value⌋ := by
  have h : 2^w < 2^(w+1) := pow_lt_pow_right₀ (by decide) (by omega)
  rw [floorRaw,floorDiv_value _ _ _ hx.1 (hx.2.1.trans_lt h) (hx.2.2.trans_lt h),Raw.value,Rat.floor_intCast_div_natCast]

def nearest (w : ℕ) (x : Raw) : ℤ × ℕ :=
  let (z,c) := calculate w 2 .add x ⟨1,2⟩
  let (a,t) := floorRaw (w+2+1) z
  (a,c+t+1)

theorem nearest_correct (w : ℕ) (x : Raw) (hx : x.Fits w) : (nearest w x).1=round x.value := by
  have half : (Raw.mk 1 2).Fits 2 := by unfold Raw.Fits;decide
  have v := calc_correct w 2 .add x ⟨1,2⟩ hx half
  dsimp only [nearest]
  rw [floor_correct _ _ v.2,show ((calculate w 2 .add x ⟨1,2⟩).1).value=x.value+1/2 from v.1,round_eq]

theorem nearest_cost (w : ℕ) (x : Raw) : (nearest w x).2 ≤ 200*(w+6)^2 := by
  dsimp only [nearest,floorRaw]
  exact (Nat.add_le_add_right (Nat.add_le_add (calc_cost w 2 .add x ⟨1,2⟩)
    (floorDiv_cost (w+2+1+1) (calculate w 2 .add x ⟨1,2⟩).1.num (calculate w 2 .add x ⟨1,2⟩).1.den)) 1).trans (by ring_nf;omega)

def encode (q : ℚ) : Raw := ⟨q.num,q.den⟩

@[simp] theorem encode_value (q : ℚ) : (encode q).value=q := q.num_div_den

theorem encode_fits (q : ℚ) (w : ℕ) (hn : q.num.natAbs≤2^w) (hd : q.den≤2^w) :
    (encode q).Fits w := ⟨q.den_pos,hn,hd⟩

end Frodo.Security.Lattice.BDDFiniteGaussian.WordSampler.Binary.RatBits

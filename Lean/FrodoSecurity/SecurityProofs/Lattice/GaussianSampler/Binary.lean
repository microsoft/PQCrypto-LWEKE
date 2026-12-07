import SecurityProofs.Lattice.GaussianSampler.Work

/-! Bit algorithms for the fixed-width arithmetic charged by the table
builder. Naturals encode little-endian words: division by two reads the
tail, remainder modulo two reads the head, and 2*x+i conses one bit.
Each loop returns its value together with its bit-step count. -/
namespace Frodo.Security.Lattice.BDDFiniteGaussian.WordSampler.Binary
set_option maxHeartbeats 550000

/-- Ripple carry; the final carry is the high output bit. The digit total
ranges from zero through three. -/
def addBits : ℕ → ℕ → ℕ → ℕ → ℕ × ℕ
  | 0,_,_,c => (c,1)
  | w+1,x,y,c =>
    let t := x%2+y%2+c
    let (v,steps) := addBits w (x/2) (y/2) (t/2)
    (2*v+t%2,steps+8)

theorem add_value (w x y c : ℕ) (hx : x<2^w) (hy : y<2^w) (hc : c≤1) :
    (addBits w x y c).1=x+y+c := by
  induction w generalizing x y c with
  | zero => simp_all [addBits]
  | succ w ih =>
    rw [pow_succ] at hx hy
    have h := ih (x/2) (y/2) ((x%2+y%2+c)/2) (by omega) (by omega) (by omega)
    simp only [addBits,h]
    omega

theorem add_cost (w x y c : ℕ) : (addBits w x y c).2=8*w+1 := by
  induction w generalizing x y c with
  | zero => rfl
  | succ w ih => simp only [addBits,ih];omega

def complement : ℕ → ℕ → ℕ
  | 0,_ => 0
  | w+1,y => 2*complement w (y/2)+(1-y%2)

theorem complement_value (w y : ℕ) (hy : y<2^w) : complement w y+y+1=2^w := by
  induction w generalizing y with
  | zero => simp_all [complement]
  | succ w ih =>
    rw [pow_succ] at hy ⊢
    have := ih (y/2) (by omega)
    simp only [complement]
    omega

/-- Subtraction returns the no-borrow flag and the low w result bits.
Projection of the carry and the low result costs at most two word scans. -/
def subtract (w x y : ℕ) : Bool × ℕ × ℕ :=
  let (a,c) := addBits w x (complement w y) 1
  (decide (2^w≤a),a%2^w,c+4*w+3)

theorem sub_value (w x y : ℕ) (hx : x<2^w) (hy : y<2^w) :
    (subtract w x y).1 = decide (y≤x) ∧ (y≤x → (subtract w x y).2.1=x-y) := by
  have hc := complement_value w y hy
  have val := add_value w x (complement w y) 1 hx (by omega) (by decide)
  simp only [subtract,val]
  constructor
  · by_cases p : y≤x
    · simp [p,show 2^w≤x+complement w y+1 by omega]
    · simp [p,show ¬2^w≤x+complement w y+1 by omega]
  · intro h
    have eq : x+complement w y+1 = (x-y)+2^w := by omega
    rw [eq,Nat.add_mod_right,Nat.mod_eq_of_lt (by omega)]

theorem sub_cost (w x y : ℕ) : (subtract w x y).2.2=12*w+4 := by
  simp only [subtract,add_cost];omega

/-- Shift-and-add multiplication with a full double-width output. -/
def mulBits (W x : ℕ) : ℕ → ℕ → ℕ × ℕ
  | 0,_ => (0,1)
  | k+1,y =>
    let (a,c) := mulBits W x k (y/2)
    if y%2=0 then (2*a,c+4) else
      let (b,t) := addBits (2*W+1) (2*a) x 0
      (b,c+t+4)

theorem mul_value (W x k y : ℕ) (hx : x<2^W) (hk : k≤W) (hy : y<2^k) :
    (mulBits W x k y).1=x*y := by
  induction k generalizing y with
  | zero => simp_all [mulBits]
  | succ k ih =>
    rw [pow_succ] at hy
    have prev := ih (y/2) (by omega) (by omega)
    have yy : y<2^W := hy.trans_le (by rw [←pow_succ]; exact Nat.pow_le_pow_right (by decide) hk)
    have h₂ : 2^W≤2^(2*W+1) := Nat.pow_le_pow_right (by decide) (by omega)
    have mid : 2*(x*(y/2))<2^(2*W+1) := by
      have eq := Nat.mod_add_div y 2
      have h : x*y<2^W*2^W := Nat.mul_lt_mul_of_lt_of_le hx yy.le (by positivity)
      rw [pow_add 2 (2*W) 1,show 2*W=W+W by omega,pow_add]
      nlinarith [Nat.mul_le_mul_left x (show 2*(y/2)≤y by omega)]
    simp only [mulBits,prev]
    split
    · have eq : y=2*(y/2) := by omega
      rw [←Nat.mul_assoc];nlinarith
    · rw [add_value _ _ _ _ mid (hx.trans_le h₂) (by decide)]
      have eq : y=2*(y/2)+1 := by omega
      nlinarith only [congrArg (x*·) eq]

theorem mul_cost (W x k y : ℕ) : (mulBits W x k y).2 ≤ 1+k*(16*W+13) := by
  induction k generalizing y with
  | zero => simp [mulBits]
  | succ k ih =>
    simp only [mulBits,add_cost]
    split <;> nlinarith [ih (y/2)]

/-- Restoring division reads one numerator bit and makes one comparison
and conditional subtraction per iteration. -/
def divBits (W d : ℕ) : ℕ → ℕ → ℕ × ℕ × ℕ
  | 0,_ => (0,0,1)
  | k+1,x =>
    let (q,r,c) := divBits W d k (x/2)
    let a := 2*r+x%2
    let (ok,v,t) := subtract (W+1) a d
    if ok then (2*q+1,v,c+t+6) else (2*q,a,c+t+6)

theorem div_invariant (W d k x : ℕ) (hd : 0<d) (hw : d<2^W) (hx : x<2^k) :
    let v := divBits W d k x
    x=v.1*d+v.2.1 ∧ v.2.1<d := by
  induction k generalizing x with
  | zero => simp_all [divBits]
  | succ k ih =>
    rw [pow_succ] at hx
    let p := divBits W d k (x/2)
    have prev : x/2=p.1*d+p.2.1 ∧ p.2.1<d := ih (x/2) (by omega)
    let a := 2*p.2.1+x%2
    have ha : a<2^(W+1) := by dsimp [a];rw [pow_succ];omega
    have hd' : d<2^(W+1) := hw.trans_le (Nat.pow_le_pow_right (by decide) (by omega))
    have sub := sub_value (W+1) a d ha hd'
    change let o := subtract (W+1) a d
           let v := if o.1 then (2*p.1+1,o.2.1,p.2.2+o.2.2+6) else (2*p.1,a,p.2.2+o.2.2+6)
           x=v.1*d+v.2.1 ∧ v.2.1<d
    dsimp only
    rw [sub.1]
    split
    · next c =>
      have le : d≤a := of_decide_eq_true c
      rw [sub.2 le]
      simp only [Nat.add_mul,Nat.mul_assoc,one_mul];dsimp [a] at *
      omega
    · next c =>
      have less : a<d := by simpa using c
      simp only [Nat.mul_assoc];dsimp [a] at *
      omega

theorem div_value (W d k x : ℕ) (hd : 0<d) (hw : d<2^W) (hx : x<2^k) :
    (divBits W d k x).1 = x/d := by
  let v := divBits W d k x
  have h := div_invariant W d k x hd hw hx
  change v.1=x/d
  have eq : x=v.1*d+v.2.1 := h.1
  conv_rhs => rw [eq,mul_comm v.1 d,Nat.mul_add_div hd,Nat.div_eq_of_lt h.2,Nat.add_zero]

theorem div_cost (W d k x : ℕ) : (divBits W d k x).2.2 = 1+k*(12*W+22) := by
  induction k generalizing x with
  | zero => simp [divBits]
  | succ k ih => simp only [divBits];split <;> simp only [ih,sub_cost] <;> ring

end Frodo.Security.Lattice.BDDFiniteGaussian.WordSampler.Binary

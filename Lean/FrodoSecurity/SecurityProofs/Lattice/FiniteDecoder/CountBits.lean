import SecurityProofs.Lattice.FiniteDecoder.GeometryBits

/-! Binary ripple-carry counters and score comparisons for the empirical
distance test. Every loop length and word bound is polynomial in K. -/
namespace Frodo.Security.Lattice.BDDApprox
open BDDBasisMetric BDDGridBudget BDDFiniteGaussian.WordSampler.Binary
set_option maxHeartbeats 600000
set_option maxRecDepth 4000

def countBits (W : ℕ) : (n : ℕ)→(Fin n→Bool)→ℕ × ℕ
  | 0,_ => (0,1)
  | n+1,f =>
    let (a,c) := countBits W n (fun j => f j.castSucc)
    let (v,t) := addBits W a (if f (Fin.last n) then 1 else 0) 0
    (v,c+t+1)

private theorem sum_le (n : ℕ) (f : Fin n→Bool) : (∑ j : Fin n, if f j then 1 else 0) ≤ n := by
  apply (Finset.sum_le_sum (g:=fun _ : Fin n => 1) (fun j _ => by split <;> norm_num)).trans_eq
  simp

theorem count_bits_correct (W n : ℕ) (w : n+1≤W) (f : Fin n→Bool) :
    (countBits W n f).1=∑ j,if f j then 1 else 0 := by
  induction n with
  | zero => simp [countBits]
  | succ n ih =>
    let g := fun j : Fin n => f j.castSucc
    have z := ih (by omega) g
    have cap := (sum_le n g).trans (show n≤W by omega)
    have room := @Nat.lt_two_pow_self W
    simp only [countBits,Fin.sum_univ_castSucc];rw [z]
    apply (add_value W _ _ 0 (cap.trans_lt room) (by split <;> omega) (by decide)).trans
    simp [g]

theorem count_bits_cost (W n : ℕ) (f : Fin n→Bool) : (countBits W n f).2=1+n*(8*W+2) := by
  induction n with
  | zero => simp [countBits]
  | succ n ih => simp only [countBits,add_cost,ih];ring

def maxLoop (W : ℕ) : List (ℕ × ℕ)→ℕ × ℕ
  | [] => (0,1)
  | (v,t)::xs =>
    let (a,c) := maxLoop W xs
    let (ge,_,d) := subtract W a v
    (if ge then a else v,c+d+t+1)

private theorem max_spec (W E : ℕ) (xs : List (ℕ × ℕ)) (fit : ∀ x∈xs,x.1<2^W) (cost : ∀ x∈xs,x.2≤E) :
    let m := maxLoop W xs
    (∀ x∈xs,x.1≤m.1) ∧ (∀ k,(∀ x∈xs,x.1≤k)→m.1≤k) ∧ m.2≤1+xs.length*(12*W+E+5) := by
  induction xs with
  | nil => simp [maxLoop]
  | cons x xs ih =>
    obtain ⟨b,t⟩ := x
    have mem {x : ℕ×ℕ} (h : x∈xs) : x∈(b,t)::xs := List.mem_cons_of_mem _ h
    obtain ⟨low,up,clk⟩ := ih (fun x h => fit _ (mem h)) (fun x h => cost _ (mem h))
    have upper := up (2^W-1) (fun x h => by obtain v := fit x (mem h);omega)
    have cap : (maxLoop W xs).1<2^W := by
      have p : 0<(2:ℕ)^W := by positivity
      omega
    have v := (sub_value W _ b cap (fit (b,t) List.mem_cons_self)).1
    have eq : (if (subtract W (maxLoop W xs).1 b).1 then (maxLoop W xs).1 else b)=max (maxLoop W xs).1 b := by
      rw [v];by_cases h : b≤(maxLoop W xs).1
      · simp [h,max_eq_left h]
      · simp [h,max_eq_right (le_of_not_ge h)]
    simp only [maxLoop,eq,sub_cost,List.length_cons]
    refine ⟨?_,?_,?_⟩
    · intro x hx;rcases List.mem_cons.mp hx with rfl|hx
      · exact le_max_right ..
      · exact (low _ hx).trans (le_max_left ..)
    · intro k h;exact max_le (up k (fun x hx => h _ (mem hx))) (h _ List.mem_cons_self)
    · have c := cost (b,t) List.mem_cons_self
      dsimp only at c;rw [Nat.add_mul];omega

def testWord (K : ℕ) :=
  let m := samples K
  let p := (K^24+K^32)*m
  101 + K^13+K^24+K^32+m+p+100*(K^24*m)+2*K^13*p

def pointScore (K W : ℕ) (ω : Transcript K) (b : Bool) (j : Fin (count K+1)) : ℕ × ℕ :=
  let (a,c) := countBits W (samples K) (fun i => ω ((b,j),i))
  let (z,d) := countBits W (samples K) (fun i => ω ((b,Fin.last (count K)),i))
  let (ge,f,k) := subtract W a z
  let (_,g,l) := subtract W z a
  let (h,t) := addBits W (K^24) j.val 0
  let (v,e) := mulBits W h W (if ge then f else g)
  (v,c+d+k+l+t+e+1)

def pointCost (K W : ℕ) := 2*(1+samples K*(8*W+2))+32*W+11+1+W*(16*W+13)

private theorem point_correct (K : ℕ) (ω : Transcript K) (b : Bool) (j : Fin (count K+1)) :
    let W := testWord K
    (pointScore K W ω b j).1=(K^24+j.val)*natGap (tally K ω b j) (tally K ω b (Fin.last (count K))) := by
  intro W
  let a := tally K ω b j
  let z := tally K ω b (Fin.last (count K))
  have nW : samples K+1 ≤ W := by dsimp [W,testWord];omega
  have aa : a ≤ samples K := sum_le _ _
  have zz : z ≤ samples K := sum_le _ _
  have rr := @Nat.lt_two_pow_self W
  have va : (countBits W (samples K) (fun i => ω ((b,j),i))).1=a := count_bits_correct _ _ nW _
  have vz : (countBits W (samples K) (fun i => ω ((b,Fin.last (count K)),i))).1=z := count_bits_correct _ _ nW _
  have av : a<2^W := by omega
  have zv : z<2^W := by omega
  have v := sub_value W a z av zv
  have u := sub_value W z a zv av
  have eq : (if (subtract W a z).1 then (subtract W a z).2.1 else (subtract W z a).2.1)=natGap a z := by
    rw [v.1];by_cases h : a≤z <;> by_cases g : z≤a <;> simp [h,g,natGap,v.2,u.2] <;> omega
  have jK : j.val≤K^32 := Nat.le_of_lt_succ j.isLt
  have jw : K^24+j.val<2^W := by
    have t : K^24+K^32≤W := by dsimp [W,testWord];omega
    omega
  have sum := add_value W (K^24) j.val 0 (by omega) (by omega) (by decide)
  have gap : natGap a z<2^W := by unfold natGap;split <;> omega
  simp only [pointScore,va,vz,eq,sum,Nat.add_zero,mul_value W _ _ _ jw le_rfl gap];rfl

private theorem point_cost (K W : ℕ) (ω : Transcript K) (b : Bool) (i : Fin (count K+1)) :
    (pointScore K W ω b i).2 ≤ pointCost K W := by
  simp only [pointScore,count_bits_cost,sub_cost,add_cost]
  dsimp only [pointCost]
  have c (a z : ℕ) := mul_cost W a W z
  apply le_trans (Nat.add_le_add_right (Nat.add_le_add_left (c _ _) _) 1)
  omega

def peakLoop (K W : ℕ) (ω : Transcript K) (b : Bool) := maxLoop W (List.ofFn (pointScore K W ω b))

theorem peak_loop (K : ℕ) (ω : Transcript K) (b : Bool) :
    let W := testWord K
    let p := peakLoop K W ω b
    p.1=peakCount K ω b ∧ p.2≤1+(count K+1)*(12*W+pointCost K W+5) := by
  intro W p
  let f := pointScore K W ω b
  have small (i) : (f i).1 ≤ peakCount K ω b := by
    rw [show (f i).1=_ from point_correct K ω b i]
    exact Finset.le_sup' (fun j : Fin (count K+1) => (K^24+j.val)*natGap (tally K ω b j) (tally K ω b (Fin.last (count K)))) (Finset.mem_univ i)
  have cap := peak_bound K ω b
  have all : peakCount K ω b<2^W := by
    apply cap.trans_lt;apply lt_of_le_of_lt _ (@Nat.lt_two_pow_self W)
    change (K^24+K^32)*samples K≤W;dsimp [W,testWord];omega
  have spec := max_spec W (pointCost K W) (List.ofFn f)
    (fun x hx => by obtain ⟨i,rfl⟩ := List.mem_ofFn.mp hx;exact (small i).trans_lt all)
    (fun x hx => by obtain ⟨i,rfl⟩ := List.mem_ofFn.mp hx;exact point_cost K W ω b i)
  refine ⟨le_antisymm (spec.2.1 _ (fun x hx => by obtain ⟨i,rfl⟩ := List.mem_ofFn.mp hx;exact small i)) ?_,?_⟩
  · apply Finset.sup'_le;intro i _
    exact (point_correct K ω b i).symm.le.trans (spec.1 _ (List.mem_ofFn.mpr ⟨i,rfl⟩))
  · simpa only [List.length_ofFn] using! spec.2.2

private def leftExpr (K low : ℕ) := RowBits.add
  (RowBits.mul (RowBits.intLit 100) (RowBits.mul (RowBits.intLit (K^24:ℕ)) (RowBits.intLit (samples K))))
  (RowBits.mul (RowBits.intLit (K^13:ℕ)) (RowBits.intLit low))
private def rightExpr (K high : ℕ) := RowBits.mul (RowBits.intLit (K^13:ℕ)) (RowBits.intLit high)

def decisionRun (K : ℕ) (ω : Transcript K) : Bool × ℕ :=
  let W := testWord K
  let (v,c) := peakLoop K W ω false
  let (u,t) := peakLoop K W ω true
  let l := leftExpr K v
  let r := rightExpr K u
  let (a,d) := l.run W
  let (b,e) := r.run W
  let (bit,h) := RatBits.less (l.width W) (r.width W) a b
  (bit,c+t+d+e+h)

def decisionPrice (K : ℕ) :=
  let W := testWord K
  let N := count K+1
  2*(1+N*(12*W+pointCost K W+5)) + RowBits.exprBudget W 9+RowBits.exprBudget W 3+162*(12*(W+1)+4)^2

theorem decision_run (K : ℕ) (ω : Transcript K) :
    (decisionRun K ω).1=decisionBit K ω ∧ (decisionRun K ω).2≤decisionPrice K := by
  let W := testWord K
  let low := peakCount K ω false
  let high := peakCount K ω true
  let L := leftExpr K low
  let R := rightExpr K high
  have lo := peak_loop K ω false
  have hi := peak_loop K ω true
  have num (a : ℕ) (h : a≤W) : (RowBits.intLit (a:ℤ)).good W :=
    RowBits.int_good (by simpa using h.trans (@Nat.lt_two_pow_self W).le)
  have p (b) : peakCount K ω b≤W := (peak_bound K ω b).trans (by
    change (K^24+K^32)*samples K≤W;dsimp [W,testWord];omega)
  have ln : L.nodes=9 := rfl
  have rn : R.nodes=3 := rfl
  have lg : L.good W := ⟨⟨num 100 (by dsimp [W,testWord];omega),
    num (K^24) (by dsimp [W,testWord];omega),num (samples K) (by dsimp [W,testWord];omega)⟩,
    num (K^13) (by dsimp [W,testWord];omega),num low (p false)⟩
  have rg : R.good W := ⟨num (K^13) (by dsimp [W,testWord];omega),num high (p true)⟩
  have leval := RowBits.Expr.correct W L lg
  have reval := RowBits.Expr.correct W R rg
  have v := RatBits.less_correct (L.width W) (R.width W) (L.run W).1 (R.run W).1 leval.2 reval.2
  have c := RatBits.less_cost (L.width W) (R.width W) (L.run W).1 (R.run W).1
  dsimp only [decisionRun]
  rw [lo.1,hi.1]
  constructor
  · apply v.trans
    rw [leval.1,reval.1]
    apply decide_eq_decide.mpr
    dsimp only [L,R,leftExpr,rightExpr,RowBits.add,RowBits.mul,RowBits.Expr.val,RatBits.Arith.value]
    simp only [RowBits.val_int];push_cast
    exact_mod_cast Iff.rfl (a:=100*(K^24*samples K)+K^13*low<K^13*high)
  · have a := RowBits.Expr.cost W L
    have b := RowBits.Expr.cost W R
    simp only [ln,rn,RowBits.Expr.width] at a b c
    change (peakLoop K W ω false).2+(peakLoop K W ω true).2+(L.run W).2+(R.run W).2+
      (RatBits.less (L.width W) (R.width W) (L.run W).1 (R.run W).1).2 ≤ _
    have ls := lo.2
    have hs := hi.2
    change (peakLoop K W ω false).2≤1+(count K+1)*(12*W+pointCost K W+5) at ls
    change (peakLoop K W ω true).2≤1+(count K+1)*(12*W+pointCost K W+5) at hs
    change _ ≤ 2*(1+(count K+1)*(12*W+pointCost K W+5))+RowBits.exprBudget W 9+
      RowBits.exprBudget W 3+162*(12*(W+1)+4)^2
    change (RatBits.less (L.width W) (R.width W) (L.run W).1 (R.run W).1).2 ≤ 162*(9*(W+1)+3*(W+1)+4)^2 at c
    rw [show 9*(W+1)+3*(W+1)=12*(W+1) by omega] at c
    omega

end Frodo.Security.Lattice.BDDApprox

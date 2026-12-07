import SecurityProofs.Lattice.GaussianSampler.ExprBits

/-! Binary public LWE rows and terminal lattice-point checks. -/
namespace Frodo.Security.Lattice.BDDFiniteGaussian.WordSampler.Binary.RowBits
open BDDApprox RatBits BDDBasisMetric
set_option maxHeartbeats 700000
set_option maxRecDepth 4000

def matrix (M : MatQ n) (x : Fin n→Expr) (i : Fin n) :=
  sum n fun j => mul (literal (M i j)) (x j)

theorem matrix_val (M : MatQ n) (x : Fin n→Expr) (i : Fin n) :
    (matrix M x i).val=mulQ M (fun j => (x j).val) i := by
  simp [matrix,sum_val,mul,Expr.val,Arith.value,mulQ]

abbrev MatFits (W : ℕ) (M : MatQ n) := ∀ i j, BDDApprox.Fits W (M i j)

theorem matrix_good (W : ℕ) (M : MatQ n) (hM : MatFits W M) (x : Fin n→Expr)
    (hx : ∀ i,(x i).good W) (i : Fin n) : (matrix M x i).good W :=
  sum_good n W _ (fun j => ⟨lit_good (hM i j),hx j⟩)

theorem matrix_nodes (M : MatQ n) (x : Fin n→Expr) (hx : ∀ i,(x i).nodes≤1) (i : Fin n) :
    (matrix M x i).nodes≤1+n*4 := (sum_nodes n 3 _ (fun j => by
      change 1+(x j).nodes+1≤3;have := hx j;omega))

/-- The public scalar before final rounding. -/
def rowExpr (q G : ℕ) (M : Bases n) (y : RationalPoint n) (s : ℚ) (mask : BDDActualRows.Row q n) (k : IVec n) (z : ℤ) :=
  let a := matrix M.dgs (fun i => intLit (k i))
  let b := matrix M.primal (fun i => intLit ((mask i).val:ℤ))
  let p := sum n fun i => mul (add (literal (y i)) (b i)) (a i)
  mul (intLit q) (add (div p (intLit q)) (div (mul (literal s) (intLit z)) (intLit G)))

theorem row_val (q G : ℕ) (M : Bases n) (y : RationalPoint n) (s : ℚ) (mask : BDDActualRows.Row q n)
    (k : IVec n) (z : ℤ) : (rowExpr q G M y s mask k z).val=
      (q:ℚ)*(rowOffsetQ q M y mask k +s*z/G) := by
  simp [rowExpr,rowOffsetQ,sum_val,matrix_val,add,div,mul,Expr.val,Arith.value,vecQ]
  left;congr 3

def rowNodes (n : ℕ) := 13+n*(2*(1+n*4)+4)

theorem row_nodes (q G : ℕ) (M : Bases n) (y : RationalPoint n) (s : ℚ) (mask : BDDActualRows.Row q n)
    (k : IVec n) (z : ℤ) : (rowExpr q G M y s mask k z).nodes≤rowNodes n := by
  let a := matrix M.dgs (fun i => intLit (k i))
  let b := matrix M.primal (fun i => intLit ((mask i).val:ℤ))
  let f := fun i => mul (add (literal (y i)) (b i)) (a i)
  have p (i) : (f i).nodes≤2*(1+n*4)+3 := by
    have l := matrix_nodes M.dgs (fun i => intLit (k i)) (fun _ => le_rfl) i
    have r := matrix_nodes M.primal (fun i => intLit ((mask i).val:ℤ)) (fun _ => le_rfl) i
    change 1+(b i).nodes+1+(a i).nodes+1≤_
    dsimp [a,b];omega
  have total := sum_nodes n _ f p
  change 1+((sum n f).nodes+1+1+(1+1+1+1+1)+1)+1≤_
  dsimp [rowNodes]
  nlinarith only [total]

theorem row_good (W q G : ℕ) [NeZero q] (M : Bases n) (y : RationalPoint n) (s : ℚ) (mask : BDDActualRows.Row q n)
    (k : IVec n) (z : ℤ) (hq : q≤2^W) (hG : G≤2^W) (hm : MatFits W M.dgs) (hb : MatFits W M.primal)
    (hy : ∀ i, BDDApprox.Fits W (y i)) (hs : BDDApprox.Fits W s) (hk : ∀ i,(k i).natAbs≤2^W) (hz : z.natAbs≤2^W) :
    (rowExpr q G M y s mask k z).good W := by
  have a := matrix_good W M.dgs hm (fun i => intLit (k i)) (fun i => int_good (hk i))
  have b := matrix_good W M.primal hb (fun i => intLit ((mask i).val:ℤ))
    (fun i => int_good (by change (mask i).val≤2^W;exact (mask i).val_lt.le.trans hq))
  have p := sum_good n W (fun i => mul (add (literal (y i)) (matrix M.primal (fun j => intLit ((mask j).val:ℤ)) i))
    (matrix M.dgs (fun j => intLit (k j)) i)) (fun i => ⟨⟨lit_good (hy i),b i⟩,a i⟩)
  exact ⟨int_good (by simpa using hq),⟨⟨p,int_good (by simpa using hq)⟩,⟨⟨lit_good hs,int_good hz⟩,int_good (by simpa using hG)⟩⟩⟩

/-- Unsigned restoring division on either constructor of the signed input.
A negative constructor represents -a-1 and therefore has residue q-1-r. -/
def residue (W q : ℕ) (x : ℤ) : ZMod q × ℕ :=
  match x with
  | .ofNat a => let (_,r,c) := divBits W q W a; ((r:ZMod q),c+W+3)
  | .negSucc a =>
    let (_,r,c) := divBits W q W a
    let (s,t) := addBits (W+1) r 1 0
    let (_,v,k) := subtract (W+1) q s
    ((v:ZMod q),c+t+k+W+6)

theorem residue_value (W q : ℕ) [NeZero q] (x : ℤ) (hw : q<2^W) (hx : x.natAbs<2^W) :
    (residue W q x).1=(x:ZMod q) := by
  have qp : 0<q := Nat.pos_of_ne_zero (NeZero.ne _)
  have base (a : ℕ) (ha : a<2^W) :
      ((divBits W q W a).2.1:ZMod q) = a ∧ (divBits W q W a).2.1<q := by
    obtain ⟨h,r⟩ := div_invariant W q W a qp hw ha
    have e := congrArg (fun x:ℕ => (x:ZMod q)) h
    push_cast at e
    exact ⟨by simpa using e.symm,r⟩
  cases x with
  | ofNat a => simpa only [residue,Int.ofNat_eq_coe,Int.cast_natCast] using (base a hx).1
  | negSucc a =>
    have ha : a<2^W := by change a+1<2^W at hx;omega
    obtain ⟨cast,small⟩ := base a ha
    let r := (divBits W q W a).2.1
    have hp : q<2^(W+1) := hw.trans_le (Nat.pow_le_pow_right (by decide) (by omega))
    have le : r+1≤q := small
    have ad := add_value (W+1) r 1 0 (small.trans hp) (by omega) (by decide)
    dsimp only [residue]
    rw [ad,Nat.add_zero,(sub_value (W+1) q (r+1) hp (le.trans_lt hp)).2 le,Nat.cast_sub le,
      ZMod.natCast_self,zero_sub,Nat.cast_add,Nat.cast_one,Int.cast_negSucc,Nat.cast_add,Nat.cast_one]
    rw [show (r:ZMod q)=(a:ZMod q) from cast]

theorem residue_cost (W q : ℕ) (x : ℤ) : (residue W q x).2 ≤ 64*(W+2)^2 := by
  cases x <;> simp only [residue,div_cost,sub_cost,add_cost] <;> nlinarith

def roundExpr (W : ℕ) (e : Expr) : ℤ × ℕ :=
  let (a,c) := e.run W
  let (z,t) := nearest (e.width W) a
  (z,c+t)

def roundBudget (W N : ℕ) := exprBudget W N+200*(N*(W+1)+6)^2

theorem rounded (W : ℕ) (e : Expr) (good : e.good W) :
    (roundExpr W e).1=round e.val ∧ (roundExpr W e).1.natAbs≤2^(e.width W+1) := by
  have c := e.correct W good
  have eq := (nearest_correct _ _ c.2).trans (congrArg round c.1)
  refine ⟨eq,?_⟩
  rw [show (roundExpr W e).1=round e.val from eq,←c.1]
  let a := (e.run W).1
  have fit : BDDApprox.Fits (e.width W) a.value :=
    ⟨a.num,a.den,(by exact_mod_cast c.2.1.ne'),by simp [Raw.value],c.2.2.1,by simpa using c.2.2.2⟩
  exact fit.rounded

theorem rounded_cost (W N : ℕ) (e : Expr) (h : e.nodes≤N) : (roundExpr W e).2≤roundBudget W N := by
  have sum := Nat.add_le_add (e.cost W) (nearest_cost (e.width W) (e.run W).1)
  apply sum.trans
  dsimp [roundBudget,exprBudget,Expr.width];gcongr

def outputWord (W q : ℕ) (e : Expr) : ZMod q × ℕ :=
  let (z,c) := roundExpr W e
  let (v,t) := residue (e.width W+W+2) q z
  (v,c+t)

def outputBudget (W N : ℕ) := roundBudget W N+64*(N*(W+1)+W+4)^2

theorem output_correct (W q : ℕ) [NeZero q] (e : Expr) (h : e.good W) (hq : q≤2^W) :
    (outputWord W q e).1=(round e.val:ZMod q) := by
  have r := rounded W e h
  rw [outputWord,residue_value _ q _ (hq.trans_lt (pow_lt_pow_right₀ (by decide) (by omega)))
    (r.2.trans_lt (pow_lt_pow_right₀ (by decide) (by omega))),r.1]

theorem output_cost (W q N : ℕ) (e : Expr) (hn : e.nodes≤N) : (outputWord W q e).2 ≤ outputBudget W N := by
  have rr := rounded_cost W N e hn
  have md := residue_cost (e.width W+W+2) q (roundExpr W e).1
  apply (Nat.add_le_add rr md).trans
  dsimp [outputBudget,Expr.width]
  rw [show e.nodes*(W+1)+W+2+2=e.nodes*(W+1)+W+4 by omega]
  gcongr

def binaryRow (W q G : ℕ) (M : Bases n) (x : RationalPoint n) (s : ℚ) (mask : BDDActualRows.Row q n)
    (k : IVec n) (z : ℤ) : BDDActualRows.Row q n × ZMod q × ℕ :=
  let design := fun i => residue (W+1) q (k i)
  let (c,v) := outputWord W q (rowExpr q G M x s mask k z)
  (fun i => (design i).1,c,v+∑ i,(design i).2)

def rowBudget (n W : ℕ) := outputBudget W (rowNodes n)+n*(64*(W+3)^2)

theorem binary_row (W q G : ℕ) [NeZero q] (M : Bases n) (y : RationalPoint n) (s : ℚ)
    (t : IntTapes q n m) (i : Fin m) (hq : q≤2^W) (hG : G≤2^W) (hm : MatFits W M.dgs) (hb : MatFits W M.primal)
    (hy : ∀ j,BDDApprox.Fits W (y j)) (hs : BDDApprox.Fits W s) (hk : ∀ j,((t.2 i).1 j).natAbs≤2^W)
    (hz : (t.2 i).2.natAbs≤2^W) :
    let out := binaryRow W q G M y s t.1 (t.2 i).1 (t.2 i).2
    out.1=(renderQ q G M y s t).1 i ∧ out.2.1=(renderQ q G M y s t).2 i ∧ out.2.2≤rowBudget n W := by
  intro out
  let e := rowExpr q G M y s t.1 (t.2 i).1 (t.2 i).2
  have h := row_good W q G M y s t.1 (t.2 i).1 (t.2 i).2 hq hG hm hb hy hs hk hz
  have nodes := row_nodes q G M y s t.1 (t.2 i).1 (t.2 i).2
  have up : 2^W<2^(W+1) := pow_lt_pow_right₀ (by decide) (by omega)
  dsimp only [out,binaryRow,renderQ,rowBudget]
  refine ⟨funext (fun j => residue_value (W+1) q ((t.2 i).1 j) (hq.trans_lt up) ((hk j).trans_lt up)),?_,?_⟩
  · rw [output_correct W q _ h hq,row_val]
  · apply Nat.add_le_add (output_cost W q _ e nodes)
    calc _ ≤ ∑ _ : Fin n, 64*(W+3)^2 := Finset.sum_le_sum (fun j _ => residue_cost (W+1) q ((t.2 i).1 j))
         _ = _ := by simp

end Frodo.Security.Lattice.BDDFiniteGaussian.WordSampler.Binary.RowBits

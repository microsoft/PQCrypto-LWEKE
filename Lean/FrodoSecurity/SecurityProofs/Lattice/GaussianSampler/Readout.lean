import SecurityProofs.Lattice.GaussianSampler.RowBits

/-! All terminal candidate coordinates and squared-distance comparisons use
bounded binary integer arithmetic. -/
namespace Frodo.Security.Lattice.BDDFiniteGaussian.WordSampler.Binary.RowBits
open BDDApprox RatBits BDDBasisMetric
set_option maxHeartbeats 550000
set_option maxRecDepth 4000

def decodeBinary (W : ℕ) (M : Bases n) (x : RationalPoint n) : IVec n × ℕ :=
  let f := fun i => roundExpr W (matrix (fun i j => M.dgs j i) (fun i => literal (x i)) i)
  (fun i => (f i).1, ∑ i,(f i).2)

theorem decode_binary (W : ℕ) (M : Bases n) (x : RationalPoint n) (hm : MatFits W M.dgs)
    (hx : ∀ i,BDDApprox.Fits W (x i)) : (decodeBinary W M x).1=decodeQ M x ∧
    (decodeBinary W M x).2≤n*roundBudget W (1+n*4) := by
  let T := fun i j => M.dgs j i
  let e := matrix T (fun i => literal (x i))
  have good (i) : (e i).good W := matrix_good W T (fun i j => hm j i) _ (fun j => lit_good (hx j)) i
  constructor
  · unfold decodeBinary decodeQ
    dsimp only
    funext i
    have va : (e i).val=mulQ T x i := by simp [e,matrix_val]
    change (roundExpr W (e i)).1 = round (mulQ T x i)
    rw [(rounded W (e i) (good i)).1,va]
  · change (∑ i, (roundExpr W (e i)).2) ≤ _
    calc _ ≤ ∑ _ : Fin n, roundBudget W (1+n*4) :=
          Finset.sum_le_sum fun i _ => rounded_cost W _ (e i) (matrix_nodes T (fun j => literal (x j)) (fun _ => le_rfl) i)
         _ = _ := by simp

def distance (M : MatQ n) (x : RationalPoint n) (k : IVec n) := sum n fun i =>
  let δ := sub (literal (x i)) (matrix M (fun i => intLit (k i)) i)
  mul δ δ

theorem distance_value (M : MatQ n) (x : RationalPoint n) (k : IVec n) :
    (distance M x k).val=∑ i,(x i-mulQ M (vecQ k) i)^2 := by
  simp [distance,sum_val,sub,mul,Expr.val,Arith.value,matrix_val,pow_two]
  rfl

def distanceNodes (n : ℕ) := 1+n*(2*(1+n*4)+6)

theorem distance_nodes (M : MatQ n) (x : RationalPoint n) (k : IVec n) :
    (distance M x k).nodes≤distanceNodes n := by
  apply sum_nodes n (2*(1+n*4)+5)
  intro i
  let e := matrix M (fun j => intLit (k j)) i
  have h : e.nodes≤1+n*4 := matrix_nodes M _ (fun _ => le_rfl) i
  change 1+e.nodes+1+(1+e.nodes+1)+1 ≤ _
  omega

theorem distance_good (W : ℕ) (M : MatQ n) (x : RationalPoint n) (k : IVec n) (hm : MatFits W M)
    (hx : ∀ i, BDDApprox.Fits W (x i)) (hk : ∀ i,(k i).natAbs≤2^W) : (distance M x k).good W := by
  apply sum_good
  intro i
  have h := matrix_good W M hm (fun j => intLit (k j)) (fun j => int_good (hk j)) i
  exact ⟨⟨lit_good (hx i),h⟩,⟨lit_good (hx i),h⟩⟩

def leExpr (W : ℕ) (a b : Expr) : Bool × ℕ :=
  let (x,c) := a.run W
  let (y,t) := b.run W
  let (out,d) := less (b.width W) (a.width W) y x
  (!out,c+t+d+1)

def cmpBudget (W N M : ℕ) := exprBudget W N+exprBudget W M+
  162*(M*(W+1)+N*(W+1)+4)^2+1

theorem comparison (W : ℕ) (a b : Expr) (ha : a.good W) (hb : b.good W) :
    (leExpr W a b).1=decide (a.val≤b.val) := by
  obtain ⟨va,fa⟩ := a.correct W ha
  obtain ⟨vb,fb⟩ := b.correct W hb
  simp only [leExpr,less_correct _ _ _ _ fb fa,va,vb]
  by_cases h : a.val≤b.val <;> simp [h,not_lt.mpr,lt_of_not_ge]

theorem comparison_cost (W N M : ℕ) (a b : Expr) (ha : a.nodes≤N) (hb : b.nodes≤M) :
    (leExpr W a b).2≤cmpBudget W N M := by
  have h := Nat.add_le_add_right (Nat.add_le_add (Nat.add_le_add (a.cost W) (b.cost W))
    (less_cost (b.width W) (a.width W) (b.run W).1 (a.run W).1)) 1
  apply h.trans
  dsimp [cmpBudget,exprBudget,Expr.width]
  gcongr

def checkBinary (W : ℕ) (M : Bases n) (x : RationalPoint n) (d : ℚ) (k : IVec n) :=
  leExpr W (distance M.primal x k) (mul (literal d) (literal d))

theorem check_binary (W : ℕ) (M : Bases n) (x : RationalPoint n) (d : ℚ) (k : IVec n)
    (hm : MatFits W M.primal) (hx : ∀ i,BDDApprox.Fits W (x i)) (hd : BDDApprox.Fits W d)
    (hk : ∀ i,(k i).natAbs≤2^W) :
    (checkBinary W M x d k).1=checkQ M x d k ∧ (checkBinary W M x d k).2≤cmpBudget W (distanceNodes n) 3 := by
  constructor
  · rw [checkBinary,comparison W (distance M.primal x k) (mul (literal d) (literal d)) (distance_good W M.primal x k hm hx hk) ⟨lit_good hd,lit_good hd⟩,distance_value]
    simp only [checkQ,mul,Expr.val,Arith.value,val_lit,pow_two]
  · exact comparison_cost W _ _ _ _ (distance_nodes M.primal x k) le_rfl

end Frodo.Security.Lattice.BDDFiniteGaussian.WordSampler.Binary.RowBits

import SecurityProofs.Lattice.GaussianSampler.RationalBits
import SecurityProofs.Lattice.FiniteDecoder.Words

/-! Binary evaluation of the rational BDD row, terminal coordinate rounding
and squared-distance validation. Expressions are finite trees and all
charged scalar operations execute the signed fraction digit kernels. -/
namespace Frodo.Security.Lattice.BDDFiniteGaussian.WordSampler.Binary.RowBits
open BDDApprox RatBits
set_option maxHeartbeats 700000
set_option maxRecDepth 4000

inductive Expr
  | lit : Raw → Expr
  | bin : Arith → Expr → Expr → Expr

def Expr.val : Expr → ℚ
  | .lit x => x.value
  | .bin o a b => o.value a.val b.val

def Expr.nodes : Expr → ℕ
  | .lit _ => 1
  | .bin _ a b => a.nodes+b.nodes+1

def Expr.good (W : ℕ) : Expr → Prop
  | .lit x => x.Fits W
  | .bin _ a b => a.good W ∧ b.good W

def Expr.width (W : ℕ) (a : Expr) := a.nodes*(W+1)

def Expr.run (W : ℕ) : Expr → Raw × ℕ
  | .lit x => (x,0)
  | .bin o a b =>
    let (u,c) := a.run W
    let (v,t) := b.run W
    let (v',d) := calculate (a.width W) (b.width W) o u v
    (v',c+t+d)

private theorem wider {x : Raw} (h : x.Fits w) (hw : w≤v) : x.Fits v :=
  ⟨h.1,h.2.1.trans (Nat.pow_le_pow_right (by decide) hw),h.2.2.trans (Nat.pow_le_pow_right (by decide) hw)⟩

theorem Expr.correct (W : ℕ) (a : Expr) (h : a.good W) :
    (a.run W).1.value=a.val ∧ (a.run W).1.Fits (a.width W) := by
  induction a with
  | lit x => exact ⟨rfl,wider h (by simp [width,nodes])⟩
  | bin o a b ia ib =>
    have h₁ := ia h.1
    have h₂ := ib h.2
    obtain ⟨r,w⟩ := calc_correct _ _ o _ _ h₁.2 h₂.2
    exact ⟨r.trans (congrArg₂ o.value h₁.1 h₂.1),wider w (by dsimp [width,nodes];nlinarith)⟩

def exprBudget (W N : ℕ) := N*(160*(N*(W+1)+4)^2)

theorem Expr.cost (W : ℕ) (a : Expr) : (a.run W).2≤exprBudget W a.nodes := by
  induction a with
  | lit x => exact Nat.zero_le _
  | bin o a b ia ib =>
    let N := a.nodes+b.nodes+1
    have hl : a.nodes≤N := by dsimp [N];omega
    have hr : b.nodes≤N := by dsimp [N];omega
    let price := 160*(N*(W+1)+4)^2
    have la : (a.run W).2 ≤ a.nodes*price := ia.trans (by dsimp [exprBudget,price];gcongr)
    have lb : (b.run W).2 ≤ b.nodes*price := ib.trans (by dsimp [exprBudget,price];gcongr)
    have both : a.width W+b.width W ≤ N*(W+1) := by dsimp [width,N];nlinarith
    have lc : (calculate (a.width W) (b.width W) o (a.run W).1 (b.run W).1).2 ≤ price :=
      (calc_cost (a.width W) (b.width W) o (a.run W).1 (b.run W).1).trans
        (Nat.mul_le_mul_left _ (Nat.pow_le_pow_left (Nat.add_le_add_right both 4) 2))
    exact (Nat.add_le_add (Nat.add_le_add la lb) lc).trans_eq (by change _ = (a.nodes+b.nodes+1)*price;ring)

def literal (x : ℚ) := Expr.lit (RatBits.encode x)
def intLit (x : ℤ) := Expr.lit ⟨x,1⟩
def add := Expr.bin Arith.add
def sub := Expr.bin Arith.sub
def mul := Expr.bin Arith.mul
def div := Expr.bin Arith.div

@[simp] theorem val_lit (x : ℚ) : (literal x).val=x := RatBits.encode_value x
@[simp] theorem val_int (x : ℤ) : (intLit x).val=(x:ℚ) := by simp [intLit,Expr.val,Raw.value]

def sum : (n : ℕ) → (Fin n→Expr) → Expr
  | 0,_ => intLit 0
  | n+1,f => add (sum n (fun i => f i.castSucc)) (f (Fin.last n))

theorem sum_val (n : ℕ) (f : Fin n→Expr) : (sum n f).val=∑ i,(f i).val := by
  induction n with
  | zero => simp [sum]
  | succ n ih => simp only [sum,add,Expr.val,Arith.value,ih,Fin.sum_univ_castSucc]

theorem sum_good (n W : ℕ) (f : Fin n→Expr) (h : ∀ i,(f i).good W) : (sum n f).good W := by
  induction n with
  | zero => exact ⟨Nat.zero_lt_one,by simp,Nat.one_le_two_pow⟩
  | succ n ih => exact ⟨ih _ (fun i => h i.castSucc),h _⟩

theorem sum_nodes (n u : ℕ) (f : Fin n→Expr) (h : ∀ i,(f i).nodes≤u) :
    (sum n f).nodes≤1+n*(u+1) := by
  induction n with
  | zero => simp [sum,intLit,Expr.nodes]
  | succ n ih =>
    have p := ih (fun i => f i.castSucc) (fun i => h i.castSucc)
    dsimp only [sum,add,Expr.nodes];nlinarith [h (Fin.last n)]

theorem lit_good {W : ℕ} {x : ℚ} (h : BDDApprox.Fits W x) : (literal x).good W :=
  encode_fits _ _ h.actual.1 h.actual.2

theorem int_good {W : ℕ} {x : ℤ} (h : x.natAbs≤2^W) : (intLit x).good W :=
  ⟨Nat.zero_lt_one,h,Nat.one_le_two_pow⟩

end Frodo.Security.Lattice.BDDFiniteGaussian.WordSampler.Binary.RowBits

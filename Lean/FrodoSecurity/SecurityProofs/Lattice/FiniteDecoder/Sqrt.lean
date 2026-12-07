import SecurityProofs.Lattice.GaussianSampler.Binary
import Mathlib.Data.Nat.Sqrt

/-! A binary restoring square-root routine for constructing the public
rational step radius from its rational square. -/
namespace Frodo.Security.Lattice.BDDApprox
open BDDFiniteGaussian.WordSampler.Binary

/-- Append two input bits, compute the next trial square, and keep the
largest feasible digit. The second projection counts bit steps. -/
def rootBits : ℕ → ℕ → ℕ × ℕ
  | 0,_ => (0,1)
  | j+1,x =>
    let (a,c) := rootBits j (x/4)
    let y := 2*a+1
    let (v,d) := mulBits (j+1) y (j+1) y
    let (ok,_,h) := subtract (2*(j+1)) x v
    (if ok then y else 2*a, c+d+h+6*(j+1)+4)

theorem root_value (j x : ℕ) (hx : x<4^j) : (rootBits j x).1=x.sqrt := by
  induction j generalizing x with
  | zero => simp only [pow_zero] at hx;have h : x=0 := by omega
            simp [rootBits,h]
  | succ j ih =>
    have hd : x/4<4^j := (Nat.div_lt_iff_lt_mul (by decide)).mpr (by simpa [pow_succ] using hx)
    let a := (x/4).sqrt
    let y := 2*a+1
    have ap : a < 2^j := Nat.sqrt_lt.mpr (by simpa [show (4:ℕ)^j=2^j*2^j by rw [←mul_pow];norm_num] using hd)
    have yy : y<2^(j+1) := by dsimp [y];rw [pow_succ];omega
    have v := mul_value (j+1) y (j+1) y yy le_rfl yy
    have eq : (2:ℕ)^(2*(j+1))=4^(j+1) := by rw [pow_mul];norm_num
    have sq : y*y<2^(2*(j+1)) := by
      rw [show 2*(j+1)=(j+1)+(j+1) by omega,pow_add]
      exact Nat.mul_lt_mul_of_lt_of_le yy yy.le (by positivity)
    have sub := (sub_value (2*(j+1)) x (y*y) (eq ▸ hx) sq).1
    have lo : (2*a)*(2*a) ≤ x := by
      have left := Nat.sqrt_le (x/4)
      change a*a ≤ x/4 at left
      have hl : a*a*4≤x := (Nat.le_div_iff_mul_le (by decide)).mp left
      nlinarith only [hl]
    have hi : x<(2*a+2)*(2*a+2) := by
      have h : x/4<(a+1)*(a+1) := Nat.sqrt_lt.mp (show a<a+1 by omega)
      have hh := (Nat.div_lt_iff_lt_mul (by decide : 0<4)).mp h
      nlinarith only [hh]
    simp only [rootBits,ih _ hd]
    change (if (subtract (2*(j+1)) x (mulBits (j+1) y (j+1) y).1).1 then y else 2*a)=x.sqrt
    rw [v,sub]
    by_cases ok : y*y≤x
    · simp only [decide_eq_true ok,if_true]
      exact Nat.le_antisymm (Nat.le_sqrt.mpr ok) (Nat.le_of_lt_succ (Nat.sqrt_lt.mpr hi))
    · simp only [decide_eq_false ok,if_false]
      exact Nat.le_antisymm (Nat.le_sqrt.mpr lo) (Nat.le_of_lt_succ (Nat.sqrt_lt.mpr (lt_of_not_ge ok)))

theorem root_cost (j x : ℕ) : (rootBits j x).2 ≤ 100*(j+1)^3 := by
  induction j generalizing x with
  | zero => simp [rootBits]
  | succ j ih =>
    let y := 2*(rootBits j (x/4)).1+1
    have mc := mul_cost (j+1) y (j+1) y
    simp only [rootBits,sub_cost]
    change (rootBits j (x/4)).2+(mulBits (j+1) y (j+1) y).2+(12*(2*(j+1))+4)+6*(j+1)+4 ≤ _
    nlinarith only [ih (x/4),mc]

theorem encoded_root (x W : ℕ) (h : x≤2^W) :
    (rootBits (W+1) x).1=x.sqrt ∧ (rootBits (W+1) x).2≤100*(W+2)^3 := by
  refine ⟨root_value _ _ (h.trans_lt ?_),root_cost _ _⟩
  have a : (2:ℕ)^W ≤ 4^W := Nat.pow_le_pow_left (by decide) W
  exact a.trans_lt (pow_lt_pow_right₀ (by decide) (by omega))

end Frodo.Security.Lattice.BDDApprox

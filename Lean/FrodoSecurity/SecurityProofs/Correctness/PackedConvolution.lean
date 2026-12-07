import SecurityProofs.Correctness.FailurePacked
import Mathlib.Algebra.BigOperators.Ring.Finset
import Mathlib.Algebra.Order.Field.GeomSum
import Mathlib.Data.Nat.ModEq
import Mathlib.Tactic.Ring
import Mathlib.Tactic.Positivity

/-! Nonnegative integer convolution in a carry-free positional representation. -/
namespace Frodo.Security.PackedConvolution
open Finset
set_option exponentiation.threshold 2048
set_option maxRecDepth 8192

def pack (b n : ℕ) (a : ℕ → ℕ) : ℕ := ∑ i ∈ range n, a i * b^i

def digit (b k v : ℕ) : ℕ := v / b^k % b

def conv (n m : ℕ) (a c : ℕ → ℕ) (k : ℕ) : ℕ :=
  ∑ i ∈ range n, ∑ j ∈ range m, if i+j=k then a i*c j else 0

theorem pack_mul (b n m : ℕ) (a c : ℕ → ℕ) :
    pack b n a * pack b m c = pack b (n+m) (conv n m a c) := by
  simp only [pack, conv, sum_mul, mul_sum]
  rw [Finset.sum_comm (s := range (n+m)) (t := range n)]
  rw [Finset.sum_comm (s := range m) (t := range n)]
  apply sum_congr rfl
  intro i hi
  rw [Finset.sum_comm (s := range (n+m)) (t := range m)]
  apply sum_congr rfl
  intro j hj
  have h : i+j < n+m := Nat.add_lt_add (mem_range.mp hi) (mem_range.mp hj)
  simp only [ite_mul, zero_mul, sum_ite_eq, mem_range, if_pos h, pow_add]
  ring

theorem conv_row (n m : ℕ) (a c : ℕ → ℕ) (k : ℕ) :
    conv n m a c k = ∑ i ∈ range n, if i ≤ k ∧ k-i < m then a i * c (k-i) else 0 := by
  apply sum_congr rfl
  intro i _
  by_cases h : i ≤ k ∧ k-i < m
  · rw [if_pos h, Finset.sum_eq_single (k-i)]
    · rw [if_pos (by omega)]
    · intro j _ hj
      exact if_neg (by omega)
    · simp [h.2]
  · rw [if_neg h]
    apply Finset.sum_eq_zero
    intro j hj
    exact if_neg (by have := mem_range.mp hj; omega)

theorem conv_sum (n m : ℕ) (a c : ℕ → ℕ) :
    ∑ k ∈ range (n+m), conv n m a c k = (∑ i ∈ range n, a i) * (∑ j ∈ range m, c j) := by
  simpa [pack] using (pack_mul 1 n m a c).symm

theorem pack_cons (b n : ℕ) (a : ℕ → ℕ) :
    pack b (n+1) a = a 0 + b * pack b n (fun i => a (i+1)) := by
  unfold pack
  rw [Finset.sum_range_succ', Finset.mul_sum]
  simp only [pow_succ, pow_zero, mul_one]
  simp only [mul_comm,mul_left_comm,mul_assoc,add_comm]

theorem digit_pack (b n : ℕ) (hb : 0 < b) (a : ℕ → ℕ) (h : ∀ i < n, a i < b) (k : ℕ) :
    digit b k (pack b n a) = if k < n then a k else 0 := by
  induction n generalizing k a with
  | zero => simp [digit,pack]
  | succ n ih =>
    rw [pack_cons]
    cases k with
    | zero =>
      simp [digit, Nat.add_mul_mod_self_left, Nat.mod_eq_of_lt (h 0 (by omega))]
    | succ k =>
      have dt : (a 0 + b * pack b n (fun i => a (i+1))) / b = pack b n (fun i => a (i+1)) := by
        rw [Nat.add_mul_div_left _ _ hb, Nat.div_eq_of_lt (h 0 (by omega)), Nat.zero_add]
      unfold digit
      rw [pow_succ', ← Nat.div_div_eq_div_mul, dt]
      simpa only [digit,Nat.succ_lt_succ_iff] using
        ih (fun i => a (i+1)) (fun i hi => h (i+1) (by omega)) k

/-- Taking the residue modulo base minus one is an exact digit sum when
the sum of the coefficients fits strictly below that modulus. -/
theorem mod_pack (b n : Nat) (a : Nat → Nat) (hs : ∑ i ∈ range n, a i < b - 1) :
    pack b n a % (b-1) = ∑ i ∈ range n, a i := by
  have hb : 1 ≤ b := by omega
  have step : b ≡ 1 [MOD b-1] := ((Nat.modEq_iff_dvd' hb).mpr (dvd_refl _)).symm
  have fold (j : Nat) : pack b j a ≡ ∑ i ∈ range j, a i [MOD b-1] := by
    induction j with
    | zero => simp [pack,Nat.ModEq]
    | succ j ih =>
      simp only [pack,sum_range_succ] at ih ⊢
      exact ih.add (by simpa using (step.pow j).mul_left (a j))
  exact Eq.trans (fold n) (Nat.mod_eq_of_lt hs)

open FailurePacked

private theorem base_pos : 0 < base := by decide
private theorem base_large : scale*scale < base := by decide +kernel
private theorem low_width : 2*scale = 2^(precision+1) := by decide +kernel
private theorem mask_digit_lt : 2*scale-1 < base := by decide +kernel
private theorem mask_pack (N : Nat) :
    mask N = pack base N (fun _ => 2*scale-1) := by
  have hb : 1 < base := by decide
  have geom := geom_sum_mul_of_one_le hb.le N
  unfold mask
  rw [Nat.shiftLeft_eq,one_mul,pow_mul, show 2^width = base from rfl, ← geom,
    Nat.mul_div_cancel _ (by omega : 0 < base-1)]
  simp only [pack,sum_mul,mul_comm]

private theorem bit_digit (v w k i : Nat) (hi : i < w) :
    (digit (2^w) k v).testBit i = v.testBit (w*k+i) := by
  simp only [digit,← pow_mul,Nat.testBit_mod_two_pow,Nat.testBit_div_two_pow,hi,decide_true,
    Bool.true_and]
  rw [Nat.add_comm]

/-- Read a complete low-bit field after clipping. The power-of-two mask drops
the fractional low bits of each product digit and the bits arriving from the
adjacent digit when shifting the entire packed product. -/
theorem clipped_lens (r N x : Nat) :
    ((x >>> (width*r + precision)) &&& mask N) =
      pack base N (fun j => digit base (j+r) x / scale) := by
  apply Nat.eq_of_testBit_eq
  intro t
  let k := t/width
  let i := t%width
  have hi : i < width := Nat.mod_lt _ (by decide)
  have split : t = width*k+i := (Nat.div_add_mod t width).symm
  have small (j : Nat) (_ : j < N) : digit base (j+r) x / scale < base :=
    (Nat.div_le_self _ _).trans_lt (Nat.mod_lt _ base_pos)
  rw [split,Nat.testBit_and,Nat.testBit_shiftRight,← bit_digit (mask N) width k i hi,
    ← bit_digit (pack base N _) width k i hi]
  change (_ && (digit base k (mask N)).testBit i) =
    (digit base k (pack base N (fun j => digit base (j+r) x / scale))).testBit i
  rw [mask_pack,digit_pack _ _ base_pos _ (fun _ _ => mask_digit_lt),digit_pack _ _ base_pos _ small]
  by_cases hk : k < N
  · simp only [if_pos hk,low_width,Nat.testBit_two_pow_sub_one]
    change _ = ((x / (2^width)^(k+r) % 2^width) / 2^precision).testBit i
    rw [Nat.testBit_div_two_pow,Nat.testBit_mod_two_pow,← pow_mul,Nat.testBit_div_two_pow]
    have bound : i + precision < width ↔ i < precision+1 := by unfold width; omega
    simp only [bound]
    have addr : i+precision+width*(k+r) = width*r+precision+(width*k+i) := by ring
    rw [addr,Bool.and_comm]
  · simp [hk]

/-- The executable masked integer multiplication implements the central
2r coefficients of convolution, each rounded down by the fixed-point scale. -/
theorem clipped_pack (r : Nat) (a c : Nat → Nat)
    (ha : ∑ i ∈ range (2*r), a i ≤ scale) (hc : ∑ i ∈ range (2*r), c i ≤ scale) :
    clippedProduct r (mask (2*r)) (pack base (2*r) a) (pack base (2*r) c) =
      pack base (2*r) (fun j => conv (2*r) (2*r) a c (j+r) / scale) := by
  let N := 2*r
  have fit (i : Nat) (hi : i < N+N) : conv N N a c i < base := by
    have le := single_le_sum (f := conv N N a c) (fun _ _ => Nat.zero_le _) (mem_range.mpr hi)
    rw [conv_sum] at le
    exact le.trans_lt ((Nat.mul_le_mul ha hc).trans_lt base_large)
  change clippedProduct r (mask N) (pack base N a) (pack base N c) = _
  rw [clippedProduct,pack_mul,clipped_lens]
  apply sum_congr rfl
  intro j hj
  have hj' := mem_range.mp hj
  have idx : j+r < N+N := by dsimp [N] at *; omega
  change digit base (j+r) (pack base (N+N) (conv N N a c)) / scale * base^j = _
  rw [digit_pack _ _ base_pos _ fit,if_pos idx]

end Frodo.Security.PackedConvolution

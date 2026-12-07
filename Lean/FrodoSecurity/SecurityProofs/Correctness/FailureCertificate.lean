import Mathlib.Algebra.BigOperators.Ring.Finset
import Mathlib.Data.Real.Basic
import Mathlib.Tactic.Linarith
import Mathlib.Tactic.Positivity
import Mathlib.Tactic.NormNum

/-! Soundness of the coefficient enclosures used in Numerics/FailureBounds.py.
The exact polynomial has nonnegative real coefficients indexed by integers.
The stored polynomial has natural coefficients representing multiples of 1/S.
The windows in the statements are finite index sets, so the certificate
applies to ordinary integer convolution before the final reduction modulo q. -/
namespace Frodo.Security.FailureCertificate

abbrev Weights := ℤ → ℕ
abbrev Polynomial := ℤ → ℝ

noncomputable def value (S : ℕ) (a : Weights) (i : ℤ) : ℝ := a i / (S : ℝ)
def Below (S : ℕ) (a : Weights) (p : Polynomial) : Prop := ∀ i, value S a i ≤ p i

theorem value_nonneg (S : ℕ) (a : Weights) (i : ℤ) : 0 ≤ value S a i := by
  unfold value
  positivity

theorem Below.nonneg {S a p} (ha : Below S a p) (i : ℤ) : 0 ≤ p i :=
  (value_nonneg S a i).trans (ha i)

theorem Below.add {S a b p r} (ha : Below S a p) (hb : Below S b r) :
    Below S (fun i => a i + b i) (fun i => p i + r i) := by
  intro i
  simpa [value, add_div] using add_le_add (ha i) (hb i)

/-- Dividing the exact integer product by S truncates one coefficient to the
fixed grid. This inequality includes the case where the stored coefficient
becomes zero. -/
theorem round_down (S x : ℕ) (hS : 0 < S) :
    ((x / S : ℕ) : ℝ) / S ≤ (x : ℝ) / ((S : ℝ) * S) := by
  have h : (0 : ℝ) < S := by exact_mod_cast hS
  rw [← div_div, div_le_div_iff_of_pos_right h, le_div_iff₀ h]
  exact_mod_cast Nat.div_mul_le_self x S

theorem Below.mul {S a b p r} (hS : 0 < S) (ha : Below S a p) (hb : Below S b r) :
    Below S (fun i => a i * b i / S) (fun i => p i * r i) := by
  intro i
  apply (round_down S _ hS).trans
  simpa only [Nat.cast_mul, value, div_mul_div_comm] using
    mul_le_mul (ha i) (hb i) (value_nonneg S b i) (ha.nonneg i)

def exactConv (window : Finset ℤ) (p r : Polynomial) (j : ℤ) : ℝ :=
  ∑ i ∈ window, p i * r (j-i)

def storedConv (S : ℕ) (active : Finset ℤ) (a b : Weights) (j : ℤ) : ℕ :=
  (∑ i ∈ active, a i * b (j-i)) / S

/-- Any window including the complete left support gives the true coefficient.
Enlarging that window only introduces zeros. -/
theorem exactConv_extend {window wide : Finset ℤ} (hw : window ⊆ wide)
    (p r : Polynomial) (support : ∀ i ∉ window, p i = 0) :
    exactConv window p r = exactConv wide p r := by
  funext j
  apply Finset.sum_subset hw
  intro i _ hi
  simp [support i hi]

theorem Below.convolve {S a b p r} (hS : 0 < S) (ha : Below S a p) (hb : Below S b r)
    {active window : Finset ℤ} (hw : active ⊆ window) :
    Below S (storedConv S active a b) (exactConv window p r) := by
  intro j
  apply (round_down S _ hS).trans
  calc
    _ = ∑ i ∈ active, value S a i * value S b (j-i) := by
      simp [value, div_mul_div_comm, div_eq_mul_inv, Finset.sum_mul, Finset.mul_sum, mul_assoc, mul_left_comm, mul_comm]
    _ ≤ ∑ i ∈ active, p i * r (j-i) := Finset.sum_le_sum fun i _ =>
      mul_le_mul (ha i) (hb (j-i)) (value_nonneg S b _) (ha.nonneg i)
    _ ≤ _ := Finset.sum_le_sum_of_subset_of_nonneg hw fun i _ _ =>
      mul_nonneg (ha.nonneg i) (hb.nonneg (j-i))

theorem Below.clip {S a p} (ha : Below S a p) (keep : Finset ℤ) :
    Below S (fun i => if i ∈ keep then a i else 0) p := by
  intro i
  by_cases h : i ∈ keep
  · simpa [h, value] using ha i
  · simpa [h, value] using ha.nonneg i

/-- Polynomial expressions include powers and repeated squaring by reusing
the same subexpression as both children of a convolution. Each convolution can
pick its own finite interval for the exact law and a smaller set to compute. -/
inductive Expr (I : Type) where
  | var (i : I)
  | add (f g : Expr I)
  | mul (f g : Expr I)
  | convolve (full active : Finset ℤ) (contained : active ⊆ full) (f g : Expr I)
  | clip (keep : Finset ℤ) (f : Expr I)

def Expr.exact {I : Type} (P : I → Polynomial) : Expr I → Polynomial
  | .var i => P i
  | .add f g => fun k => f.exact P k + g.exact P k
  | .mul f g => fun k => f.exact P k * g.exact P k
  | .convolve full _ _ f g => exactConv full (f.exact P) (g.exact P)
  | .clip _ f => f.exact P

def Expr.stored {I : Type} (S : ℕ) (A : I → Weights) : Expr I → Weights
  | .var i => A i
  | .add f g => fun k => f.stored S A k + g.stored S A k
  | .mul f g => fun k => f.stored S A k * g.stored S A k / S
  | .convolve _ active _ f g => storedConv S active (f.stored S A) (g.stored S A)
  | .clip keep f => fun k => if k ∈ keep then f.stored S A k else 0

theorem Expr.sound {I : Type} {S : ℕ} (hS : 0 < S) (A : I → Weights)
    (P : I → Polynomial) (seed : ∀ i, Below S (A i) (P i)) (e : Expr I) :
    Below S (e.stored S A) (e.exact P) := by
  induction e with
  | var i => exact seed i
  | add _ _ hf hg => exact hf.add hg
  | mul _ _ hf hg => exact hf.mul hS hg
  | convolve _ _ hw _ _ hf hg => exact hf.convolve hS hg hw
  | clip keep _ hf => exact hf.clip keep

/-- Arbitrary event on the final integer noise, including an event depending
only on its residue modulo q. The true event mass lies between the stored
event mass and that mass plus the unaccounted total probability. -/
theorem tail_interval {S a p} (h : Below S a p) {domain bad : Finset ℤ}
    (sub : bad ⊆ domain) (norm : ∑ i ∈ domain, p i = 1) :
    (∑ i ∈ bad, value S a i) ≤ ∑ i ∈ bad, p i ∧
    (∑ i ∈ bad, p i) ≤ (∑ i ∈ bad, value S a i) + (1 - ∑ i ∈ domain, value S a i) := by
  constructor
  · exact Finset.sum_le_sum fun i _ => h i
  · have hc := Finset.sum_le_sum (s := domain \ bad) fun i _ => h i
    have h₁ := Finset.sum_sdiff (f := p) sub
    have h₂ := Finset.sum_sdiff (f := value S a) sub
    linarith


end Frodo.Security.FailureCertificate

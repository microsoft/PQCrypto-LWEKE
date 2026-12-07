import SecurityProofs.Correctness.CorrectnessBudget
import SecurityProofs.Correctness.PKECorrectness
import SecurityProofs.Correctness.Spreadness
import Mathlib.Data.Fin.Rev
import Mathlib.MeasureTheory.OuterMeasure.Basic

/-! The ideal fresh-coefficient experiment of §4.1. Two full matrices of
dot products and an independent error matrix form the combined noise. Rows
and columns reused in different output cells may produce dependent failures. -/
namespace Frodo.Security.FailureLaw
open CorrectnessBudget MeasureTheory
open scoped BigOperators ENNReal
noncomputable section

/-- Push forward the product of two independent laws. -/
def mix (f : α → β → γ) (p : PMF α) (q : PMF β) : PMF γ :=
  p.bind fun a => q.map (f a)

private theorem map_mix (p : PMF α) (q : PMF β) (f : α → α') (g : β → β') (h : α' → β' → γ) :
    mix h (p.map f) (q.map g) = mix (fun a b => h (f a) (g b)) p q := by
  simp [mix, PMF.bind_map, PMF.map_comp, Function.comp_def]

abbrev Draws {R : Type} (p : PMF R) (n : ℕ) := sampleKeys p n
abbrev Square (R : Type) := Fin 8 → Fin 8 → R
variable {R : Type} [CommRing R]

def prodLaw (p : PMF R) : PMF R := mix (· * ·) p p
def addLaw (p q : PMF R) : PMF R := mix (· + ·) p q

def sumProducts (p : PMF R) : ℕ → PMF R
  | 0 => PMF.pure 0
  | n+1 => addLaw (prodLaw p) (sumProducts p n)

private def dot (x y : Fin n → R) := ∑ i, x i * y i

/-- An independent row and column give the n-fold convolution of the
one-coordinate product law. -/
theorem dot_law (p : PMF R) (n : ℕ) :
    mix dot (Draws p n) (Draws p n) = sumProducts p n := by
  induction n with
  | zero => simp [Draws, sampleKeys, mix, dot, sumProducts, PMF.pure_map]
  | succ n ih =>
    rw [sumProducts, ← ih]
    simp only [Draws, sampleKeys, addLaw, prodLaw, mix, PMF.bind_bind, PMF.bind_map,
      PMF.map_bind, PMF.map_comp, Function.comp_def]
    apply congrArg (p.bind)
    funext a
    rw [PMF.bind_comm (sampleKeys p n) p]
    simp only [dot, Fin.sum_univ_succ, Fin.cons_zero, Fin.cons_succ]

/-- Index the two n-by-8 matrices by columns, and the two 8-by-n matrices
by rows. Each coordinate is independently drawn from p. -/
def products (p : PMF R) (n : ℕ) : PMF (Square R) :=
  let blocks := Draws (Draws p n) 8
  mix (fun rows cols i j => dot (rows i) (cols j)) blocks blocks

def errors (p : PMF R) : PMF (Square R) := Draws (Draws p 8) 8

def cell (i j : Fin 8) (a : Square R) := a i j

private theorem products_marginal (p : PMF R) (n : ℕ) (i j : Fin 8) :
    (products p n).map (cell i j) = sumProducts p n := by
  let blocks := Draws (Draws p n) 8
  calc
    _ = mix dot (blocks.map (fun a => a i)) (blocks.map (fun a => a j)) := by
      rw [map_mix]
      simp [products, blocks, mix, cell, PMF.map_bind, PMF.map_comp, Function.comp_def]
    _ = _ := by rw [sampleKeys_marginal, sampleKeys_marginal, dot_law]

omit [CommRing R] in
private theorem errors_marginal (p : PMF R) (i j : Fin 8) : (errors p).map (cell i j) = p := by
  calc
    _ = ((errors p).map (fun a => a i)).map (fun row => row j) := by rw [PMF.map_comp]; rfl
    _ = p := by rw [errors, sampleKeys_marginal, sampleKeys_marginal]

/-- The full combined noise S′E+E″−E′S in the independent-coefficient model. -/
def law (p : PMF R) (n : ℕ) : PMF (Square R) :=
  mix (fun a b i j => a i j - b i j)
    (mix (fun a b i j => a i j + b i j) (products p n) (errors p)) (products p n)

def single (p : PMF R) (n : ℕ) : PMF R := mix (· - ·) (addLaw (sumProducts p n) p) (sumProducts p n)

omit [CommRing R] in
private theorem map_mix_cell (i j : Fin 8) (f : R → R → R) (u v : PMF (Square R)) :
    (mix (fun a b k l => f (a k l) (b k l)) u v).map (cell i j) =
      mix f (u.map (cell i j)) (v.map (cell i j)) := by
  rw [map_mix]
  simp [mix, cell, PMF.map_bind, PMF.map_comp, Function.comp_def]

theorem marginal (p : PMF R) (n : ℕ) (i j : Fin 8) : (law p n).map (cell i j) = single p n := by
  unfold law single addLaw
  rw [map_mix_cell i j (· - ·), map_mix_cell i j (· + ·), products_marginal, errors_marginal]

/-- The paper's factor 64 needs only the single-cell law. -/
theorem failure_le_64 (p : PMF R) (n : ℕ) (bad : Set R) :
    (law p n).toOuterMeasure {a | ∃ i j, a i j ∈ bad} ≤ 64 * (single p n).toOuterMeasure bad := by
  let E (v : Fin 8 × Fin 8) := cell (R:=R) v.1 v.2 ⁻¹' bad
  have cover : {a : Square R | ∃ i j, a i j ∈ bad} = ⋃ v, E v := by ext; simp [E, cell]
  rw [cover]
  refine (measure_iUnion_fintype_le (law p n).toOuterMeasure E).trans_eq ?_
  have hE (v : Fin 8 × Fin 8) : (law p n).toOuterMeasure (E v) = (single p n).toOuterMeasure bad := by
    rw [← marginal p n v.1 v.2, PMF.toOuterMeasure_map_apply]
  simp [hE, nsmul_eq_mul]

theorem add_assoc_law (p q s : PMF R) :
    addLaw (addLaw p q) s = addLaw p (addLaw q s) := by
  simp only [addLaw, mix, PMF.bind_bind, PMF.bind_map, PMF.map_bind, PMF.map_comp,
    Function.comp_def, add_assoc]

theorem add_comm_law (p q : PMF R) : addLaw p q = addLaw q p := by
  unfold addLaw mix
  simp only [PMF.map]
  rw [PMF.bind_comm]
  simp [add_comm, Function.comp_def]

private theorem add_neg_law (p q : PMF R) :
    (addLaw p q).map Neg.neg = addLaw (p.map Neg.neg) (q.map Neg.neg) := by
  rw [addLaw, addLaw, map_mix]
  simp only [mix, PMF.map_bind, PMF.map_comp, Function.comp_def, neg_add]

private theorem symmetric_products (p : PMF R) (h : p.map Neg.neg = p) (n : ℕ) :
    (sumProducts p n).map Neg.neg = sumProducts p n := by
  induction n with
  | zero => simp [sumProducts, PMF.pure_map]
  | succ n ih =>
    have sym : (prodLaw p).map Neg.neg = prodLaw p := by
      calc
        _ = mix (· * ·) p (p.map Neg.neg) := by
          simp only [prodLaw, mix, PMF.map_bind, PMF.map_comp, Function.comp_def, mul_neg]
        _ = _ := by rw [h]; rfl
    rw [sumProducts, add_neg_law, ih, sym]

theorem split_products (p : PMF R) (n m : ℕ) :
    sumProducts p (n+m) = addLaw (sumProducts p n) (sumProducts p m) := by
  induction n with
  | zero =>
    simp only [Nat.zero_add, sumProducts, addLaw, mix, PMF.pure_bind, zero_add]
    exact (PMF.map_id _).symm
  | succ n ih =>
    simp only [Nat.succ_add, sumProducts, ih, add_assoc_law]

/-- For symmetric Frodo noise the signed difference of two n-term product
sums has the law of a sum of 2n independent products. -/
theorem symmetric_single (p : PMF R) (h : p.map Neg.neg = p) (n : ℕ) :
    single p n = addLaw p (sumProducts p (2*n)) := by
  have hs := symmetric_products p h n
  have eq (u v : PMF R) : mix (· - ·) u v = addLaw u (v.map Neg.neg) := by
    simp only [mix, addLaw, PMF.map_comp, Function.comp_def, sub_eq_add_neg]
  rw [single, eq, hs, add_comm_law (sumProducts p n) p, add_assoc_law, ← split_products, two_mul]

open Spreadness

theorem table_symmetry (l : Level) : (errorLaw l).map Neg.neg = errorLaw l := by
  have hw (i : Fin (weights l).length) : (weights l).get i.rev = (weights l).get i := by
    revert i; cases l <;> decide
  have hv (i : Fin (weights l).length) : residue l i.rev = -(residue l i) := by
    revert i; cases l <;> decide
  have revLaw : (tableLaw l).map Fin.rev = tableLaw l := by
    ext i
    rw [PMF.map_apply, tsum_eq_single i.rev]
    · simp only [Fin.rev_rev, if_true]
      change ((weights l).get i.rev : ℝ≥0∞) / 65536 = _
      rw [hw]; rfl
    · intro j hj
      exact if_neg (fun he => hj ((Fin.rev_eq_iff.mp he.symm)))
  calc
    _ = ((tableLaw l).map Fin.rev).map (residue l) := by
      simp only [errorLaw, PMF.map_comp]
      congr 1
      funext i
      exact (hv i).symm
    _ = _ := by rw [revLaw]; rfl

private local instance ringEltCommRing (l : Level) : CommRing (RingElt l) :=
  Fin.instCommRing (2 ^ width l)

/-- The residue-ring distribution propagated by the Table 4 convolution. -/
theorem profile_failure (l : Level) (bad : Set (RingElt l)) :
    (law (errorLaw l) (dimension l)).toOuterMeasure {a | ∃ i j, a i j ∈ bad} ≤
      64 * (addLaw (errorLaw l) (sumProducts (errorLaw l) (2*dimension l))).toOuterMeasure bad := by
  cases l <;>
    simpa only [symmetric_single _ (table_symmetry _)] using
      failure_le_64 (errorLaw _) (dimension _) bad

def messageBits : Level → ℕ | .l640 => 2 | .l976 => 3 | .l1344 => 4

/-- The precise tail set counted by the numerical certificate, using the
nonnegative residue representative and Appendix B's upward tie convention. -/
def badResidues (l : Level) : Set (RingElt l) :=
  let half := (Decoding.stride (width l) (messageBits l) : ℝ)/2
  {a | half ≤ a.val ∧ (a.val:ℝ) < (2:ℝ)^(width l) - half}

theorem profile_honest_failure (l : Level) (msg : Fin 8 → Fin 8 → ℤ) :
    (law (errorLaw l) (dimension l)).toOuterMeasure {a | ∃ i j,
      Decoding.dc (width l) (messageBits l)
        (Decoding.ec (width l) (messageBits l) (msg i j) + ((a i j).val:ℤ)) ≠
        (msg i j : ZMod (2^messageBits l))} ≤
      64 * (addLaw (errorLaw l) (sumProducts (errorLaw l) (2*dimension l))).toOuterMeasure
        (badResidues l) := by
  have B_le : messageBits l ≤ width l := by cases l <;> decide
  simpa only [Decoding.dc_translate, ne_eq, add_eq_right, Decoding.bad_residue B_le,
    badResidues, Set.mem_setOf_eq] using profile_failure l (badResidues l)

end
end Frodo.Security.FailureLaw


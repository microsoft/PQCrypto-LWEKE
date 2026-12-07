import Mathlib.Data.Matrix.Basic
import Mathlib.Tactic.Abel
import Mathlib.Data.ZMod.Basic
import Mathlib.Data.Fintype.BigOperators
import Mathlib.Algebra.BigOperators.Group.Finset.Basic
import Mathlib.Tactic.Linarith

/-! The algebraic change of variables and the binary rank estimate in Theorem 4.
Rows are samples, so the chosen square block acts on the secret on the left. -/
namespace Frodo.Security.NormalForm
open Matrix
open scoped BigOperators

section Pivot
variable {R : Type} [CommRing R] {n m : Type} [Fintype n] [DecidableEq n]

/-- Subtract the pivot labels from the remaining labels after the corresponding
change of design. The errors in the pivot samples form the new secret. -/
theorem real_pivot (P H : Matrix n n R) (h : H * P = 1)
    (X : Matrix m n R) (s e₀ : n → R) (e : m → R) :
    let Z := -(X * H)
    let b₀ := P *ᵥ s + e₀
    let b := X *ᵥ s + e
    b - (X * H) *ᵥ b₀ = Z *ᵥ e₀ + e := by
  simp only [Matrix.mulVec_add, Matrix.mulVec_mulVec, Matrix.mul_assoc, h,
    Matrix.mul_one, Matrix.neg_mulVec]
  abel

/-- The linear change of design is a permutation. Uniform remaining rows
therefore stay uniform when the pivot block is fixed. -/
def pivotDesignEquiv (P H : Matrix n n R) (h : H * P = 1) (h' : P * H = 1) :
    Matrix m n R ≃ Matrix m n R where
  toFun X := -(X * H)
  invFun Z := -(Z * P)
  left_inv X := by simp [Matrix.mul_assoc, h, Matrix.neg_mul]
  right_inv Z := by simp [Matrix.mul_assoc, h', Matrix.neg_mul]

/-- For fixed pivot labels, the design and the remaining labels in the
uniform experiment undergo a joint permutation. -/
def nullPivotEquiv (P H : Matrix n n R) (h : H * P = 1) (h' : P * H = 1)
    (b₀ : n → R) : (Matrix m n R × (m → R)) ≃ (Matrix m n R × (m → R)) where
  toFun x := (-(x.1 * H), x.2 - (x.1 * H) *ᵥ b₀)
  invFun z := (-(z.1 * P), z.2 - z.1 *ᵥ b₀)
  left_inv x := by
    rcases x with ⟨X,b⟩
    simp [Matrix.mul_assoc, h, Matrix.neg_mul, Matrix.neg_mulVec]
  right_inv z := by
    rcases z with ⟨Z,b⟩
    simp [Matrix.mul_assoc, h', Matrix.neg_mul, Matrix.neg_mulVec]

end Pivot

abbrev Vec (n : ℕ) := Fin n → ZMod 2
abbrev Design (n t : ℕ) := Matrix (Fin t) (Fin n) (ZMod 2)

private def testMap (w : Vec n) : Design n t →+ Vec t where
  toFun A := A *ᵥ w
  map_zero' := Matrix.zero_mulVec _
  map_add' A B := Matrix.add_mulVec A B w

private theorem test_surj {w : Vec n} (hw : w ≠ 0) :
    Function.Surjective (testMap (t := t) w) := by
  classical
  obtain ⟨j,hj⟩ : ∃ j, w j ≠ 0 := by
    by_contra! h
    exact hw (funext h)
  have hone : w j = 1 := (show ∀ z : ZMod 2, z ≠ 0 → z = 1 by decide) _ hj
  intro b
  refine ⟨Matrix.of (fun i k => if k = j then b i else 0), ?_⟩
  funext i
  change (∑ k, (if k = j then b i else 0) * w k) = b i
  simp [ite_mul, hone]

private noncomputable def fiberEquiv {X Y : Type} [AddCommGroup X] [AddCommGroup Y]
    (f : X →+ Y) (hf : Function.Surjective f) :
    X ≃ ({x : X // f x = 0} × Y) where
  toFun x := (⟨x - (hf (f x)).choose, by simp [(hf _).choose_spec]⟩, f x)
  invFun y := y.1.val + (hf y.2).choose
  left_inv x := by simp
  right_inv := by
    rintro ⟨⟨x,hx⟩, y⟩
    simp [hx, (hf _).choose_spec]

noncomputable def annihilators {n : ℕ} (t : ℕ) (w : Vec n) : Finset (Design n t) := by
  classical
  exact Finset.univ.filter (fun A => A *ᵥ w = 0)

/-- Each nonzero binary left-nullspace witness imposes one independent
linear equation per sampled row. This identity gives probability 2^(-t). -/
theorem annihilators_count {w : Vec n} (hw : w ≠ 0) (t : ℕ) :
    (annihilators t w).card * 2^t = Fintype.card (Design n t) := by
  classical
  have equ := (Fintype.card_congr (fiberEquiv (testMap (t := t) w) (test_surj hw))).symm
  rw [Fintype.card_prod] at equ
  convert equ using 2
  · exact (Fintype.card_ofFinset (annihilators t w) (p := {x | (testMap w) x = 0})
      (by intro x; simp [annihilators, testMap])).symm
  · simp [Vec, ZMod.card]

noncomputable def badDesigns (n t : ℕ) : Finset (Design n t) := by
  classical
  exact (Finset.univ.erase (0 : Vec n)).biUnion (annihilators t)

/-- Under a uniform binary design with n+k rows, the probability of a
nontrivial kernel is at most 2^(-k). Expressed in integer counts so there
is no rounding and no assumption that the columns are independent. -/
theorem rank_failure_count (n k : ℕ) :
    (badDesigns n (n+k)).card * 2^k ≤ Fintype.card (Design n (n+k)) := by
  classical
  let ws := Finset.univ.erase (0 : Vec n)
  let t := n+k
  have union : (badDesigns n t).card ≤ ∑ w ∈ ws, (annihilators t w).card :=
    Finset.card_biUnion_le
  have bound := Nat.mul_le_mul_right (2^t) union
  rw [Finset.sum_mul] at bound
  have B : (badDesigns n t).card * 2^t ≤ ws.card * Fintype.card (Design n t) := by
    calc
      _ ≤ _ := bound
      _ = _ := by
        rw [Finset.sum_congr rfl (fun w hw => annihilators_count (Finset.mem_erase.mp hw).1 t)]
        simp [ws, Vec, ZMod.card]
  have cardle : ws.card ≤ 2^n := by
    apply le_trans (Finset.card_le_univ _)
    simp [Vec, ZMod.card]
  have C := le_trans B (Nat.mul_le_mul_right _ cardle)
  dsimp [t] at C ⊢
  rw [pow_add] at C
  exact Nat.le_of_mul_le_mul_left (by simpa [Nat.mul_assoc, Nat.mul_left_comm, Nat.mul_comm] using C)
    (Nat.two_pow_pos n)

end Frodo.Security.NormalForm

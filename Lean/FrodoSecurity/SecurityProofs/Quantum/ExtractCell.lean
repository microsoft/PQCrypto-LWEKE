import SecurityProofs.Quantum.Puncture
import Mathlib.Analysis.InnerProductSpace.Projection.Basic
import Mathlib.Analysis.InnerProductSpace.Projection.FiniteDimensional

/-! A single database cell in the compressed random oracle. Decompression
swaps the empty symbol and the uniform superposition of oracle values. The
commutator with the target-fiber projector is small for sparse fibers. -/
namespace Frodo.Security.QuantumExtract
open QuantumPuncture
open scoped Classical ComplexConjugate
noncomputable section
variable {Y : Type} [Fintype Y] [Nonempty Y]

abbrev Cell (Y : Type) [Fintype Y] := State (Option Y)

def empty (Y : Type) [Fintype Y] : Cell Y := EuclideanSpace.single none 1

def flat (Y : Type) [Fintype Y] : Cell Y :=
  (WithLp.equiv 2 _).symm (fun o => match o with
    | none => 0
    | some _ => ((Real.sqrt (Fintype.card Y:ℝ))⁻¹ : ℝ))

def axis (Y : Type) [Fintype Y] : Cell Y := empty Y - flat Y

omit [Nonempty Y] in
private theorem weight_sq : ‖(((Real.sqrt (Fintype.card Y:ℝ))⁻¹ : ℝ):ℂ)‖^2 =
    (Fintype.card Y:ℝ)⁻¹ := by
  rw [Complex.norm_real,Real.norm_eq_abs,sq_abs,inv_pow,Real.sq_sqrt (Nat.cast_nonneg _)]

theorem axis_sq : ‖axis Y‖^2=2 := by
  rw [PiLp.norm_sq_eq_of_L2 (fun _ : Option Y => ℂ),Fintype.sum_option]
  have hn : (axis Y) none = 1 := by simp [axis,empty,flat]
  have hs (y : Y) : (axis Y) (some y) = -(((Real.sqrt (Fintype.card Y:ℝ))⁻¹ : ℝ):ℂ) := by
    simp [axis,empty,flat]
  have pos : (Fintype.card Y:ℝ) ≠ 0 := by exact_mod_cast Fintype.card_ne_zero
  norm_num [hn,hs,weight_sq,pos]

/-- The compressed-oracle cell unitary, a Householder reflection. -/
def decompress (Y : Type) [Fintype Y] : Unitary (Option Y) :=
  (Submodule.span ℂ ({axis Y} : Set (Cell Y)))ᗮ.reflection

theorem decompress_apply (v : Cell Y) :
    decompress Y v = v - (inner (𝕜:=ℂ) (axis Y) v) • axis Y := by
  have nC : (‖axis Y‖:ℂ)^2=2 := by exact_mod_cast (axis_sq (Y:=Y))
  rw [decompress,Submodule.reflection_orthogonal_apply,Submodule.reflection_singleton_apply]
  change -((2:ℕ) • ((inner (𝕜:=ℂ) (axis Y) v) / ((‖axis Y‖:ℂ)^2)) • axis Y - v) = _
  rw [nC]
  rw [neg_sub,two_smul,←add_smul]
  congr 2
  ring

theorem decompress_empty : decompress Y (empty Y) = flat Y := by
  rw [decompress_apply]
  have ip : inner (𝕜:=ℂ) (axis Y) (empty Y) = 1 := by
    rw [empty,EuclideanSpace.inner_single_right]
    simp [axis,empty,flat]
  rw [ip,one_smul,axis,sub_sub_cancel]

theorem decompress_flat : decompress Y (flat Y) = empty Y := by
  rw [←decompress_empty]
  exact Submodule.reflection_reflection _ _

/-- Project onto the stored values in a target fiber. Empty cells never match. -/
def project (S : Finset Y) (v : Cell Y) : Cell Y :=
  (WithLp.equiv 2 _).symm (fun o => match o with
    | none => 0 | some y => if y ∈ S then v o else 0)

omit [Nonempty Y] in
private theorem project_sub (S : Finset Y) (u v : Cell Y) :
    project S (u-v) = project S u - project S v := by
  ext o
  cases o with
  | none => simp [project]
  | some y => by_cases hy : y∈S <;> simp [project,hy]

omit [Nonempty Y] in
private theorem project_smul (S : Finset Y) (c : ℂ) (v : Cell Y) :
    project S (c • v) = c • project S v := by
  ext o
  cases o with
  | none => simp [project]
  | some y => by_cases hy : y∈S <;> simp [project,hy]

omit [Nonempty Y] in
private theorem project_inner (S : Finset Y) (u v : Cell Y) :
    inner (𝕜:=ℂ) u (project S v) = inner (𝕜:=ℂ) (project S u) v := by
  rw [PiLp.inner_apply,PiLp.inner_apply]
  apply Finset.sum_congr rfl
  intro o _
  cases o with
  | none => simp [project]
  | some y => by_cases hy : y∈S <;> simp [project,hy]

omit [Nonempty Y] in
theorem project_axis_sq (S : Finset Y) :
    ‖project S (axis Y)‖^2 = (S.card:ℝ)/Fintype.card Y := by
  rw [PiLp.norm_sq_eq_of_L2 (fun _ : Option Y => ℂ),Fintype.sum_option]
  have one (y : Y) : ‖(project S (axis Y)) (some y)‖^2 =
      if y ∈ S then (Fintype.card Y:ℝ)⁻¹ else 0 := by
    by_cases hy : y∈S <;> simp [axis,empty,flat,project,hy,weight_sq]
  simp only [one]
  simp [project,←Finset.sum_filter,div_eq_mul_inv]

/-- Local commutator before extending by identity on the other registers. -/
theorem cell_commutator (S : Finset Y) (v : Cell Y) :
    ‖decompress Y (project S v) - project S (decompress Y v)‖ ≤
      (2*Real.sqrt 2*Real.sqrt ((S.card:ℝ)/Fintype.card Y))*‖v‖ := by
  rw [decompress_apply,decompress_apply,project_sub,project_smul,project_inner]
  have eq (a b c : Cell Y) : a-b-(a-c)=c-b := by abel
  rw [eq]
  have pv : ‖project S (axis Y)‖ = Real.sqrt ((S.card:ℝ)/Fintype.card Y) := by
    rw [← project_axis_sq S,Real.sqrt_sq (norm_nonneg _)]
  have av : ‖axis Y‖ = Real.sqrt 2 := by rw [←axis_sq (Y:=Y),Real.sqrt_sq (norm_nonneg _)]
  apply (norm_sub_le _ _).trans
  rw [norm_smul,norm_smul]
  calc
    _ ≤ (‖axis Y‖ * ‖v‖)*‖project S (axis Y)‖ + (‖project S (axis Y)‖*‖v‖)*‖axis Y‖ :=
      add_le_add (mul_le_mul_of_nonneg_right (norm_inner_le_norm ..) (norm_nonneg _))
        (mul_le_mul_of_nonneg_right (norm_inner_le_norm ..) (norm_nonneg _))
    _ = _ := by rw [pv,av]; ring

end
end Frodo.Security.QuantumExtract

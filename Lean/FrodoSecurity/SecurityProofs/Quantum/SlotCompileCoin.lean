import SecurityProofs.Quantum.ExtractCell

/-! Preparation of the uniform superposition over an arbitrary embedded finite
sample space in a fresh register. -/
namespace Frodo.Security.QuantumSlotCoins
open QuantumPuncture
open scoped Classical ComplexConjugate
set_option linter.unusedSectionVars false
noncomputable section
variable {Y A : Type} [Fintype Y] [Nonempty Y] [Fintype A]

def flat (e : Y ↪ A) : State (Option A) :=
  (WithLp.equiv 2 _).symm fun o => o.elim 0 fun a =>
    if a ∈ Finset.univ.map e then ((Real.sqrt (Fintype.card Y:ℝ))⁻¹ : ℝ) else 0

@[simp] theorem flat_none (e : Y ↪ A) : flat e none = 0 := rfl

@[simp] theorem flat_mem (e : Y ↪ A) (y : Y) : flat e (some (e y)) = ((Real.sqrt (Fintype.card Y:ℝ))⁻¹ : ℝ) := by
  simp [flat]

theorem flat_outside (e : Y ↪ A) (a : A) (ha : a ∉ Set.range e) : flat e (some a) = 0 := by
  simp [flat,Finset.mem_map,Set.mem_range] at ha ⊢; exact fun x h => False.elim (ha x h)

private def axis (e : Y ↪ A) := QuantumExtract.empty A - flat e

private theorem axis_sq (e : Y ↪ A) : ‖axis e‖^2 = 2 := by
  rw [PiLp.norm_sq_eq_of_L2 (fun _ : Option A => ℂ),Fintype.sum_option]
  have atNone : axis e none=1 := by simp [axis,QuantumExtract.empty]
  have atSome (a : A) : axis e (some a) =
      if a∈Finset.univ.map e then -(((Real.sqrt (Fintype.card Y:ℝ))⁻¹ : ℝ):ℂ) else 0 := by
    by_cases h : a∈Finset.univ.map e <;> simp [axis,QuantumExtract.empty,flat] at h ⊢ <;> simp_all
  have weight : ‖(-(((Real.sqrt (Fintype.card Y:ℝ))⁻¹ : ℝ):ℂ))‖^2=(Fintype.card Y:ℝ)⁻¹ := by
    rw [norm_neg,Complex.norm_real,Real.norm_eq_abs,sq_abs,inv_pow,Real.sq_sqrt (Nat.cast_nonneg _)]
  rw [atNone]; simp only [atSome,apply_ite,norm_zero,zero_pow (by decide : 2≠0),weight,
    ite_pow, Finset.sum_ite_mem,Finset.univ_inter,Finset.sum_const,Finset.card_map,Finset.card_univ,nsmul_eq_mul,
    norm_one,one_pow]
  have pos : (Fintype.card Y:ℝ)≠0 := by exact_mod_cast Fintype.card_ne_zero
  rw [mul_inv_cancel₀ pos]; norm_num

def gate (e : Y ↪ A) : Unitary (Option A) := (Submodule.span ℂ ({axis e} : Set (State (Option A))))ᗮ.reflection

theorem gate_empty (e : Y ↪ A) : gate e (EuclideanSpace.single none (1 : ℂ)) = flat e := by
  let v := QuantumExtract.empty A
  have ip : inner (𝕜:=ℂ) (axis e) v = 1 := by
    rw [show v=EuclideanSpace.single none (1 : ℂ) from rfl,EuclideanSpace.inner_single_right]
    simp [axis,QuantumExtract.empty]
  have n : (‖axis e‖:ℂ)^2=2 := by exact_mod_cast axis_sq e
  change gate e v=flat e
  rw [gate,Submodule.reflection_orthogonal_apply,Submodule.reflection_singleton_apply]
  change -((2:ℕ) • ((inner (𝕜:=ℂ) (axis e) v) / ((‖axis e‖:ℂ)^2)) • axis e - v) = _
  rw [ip,n,neg_sub,two_smul,←add_smul]
  norm_num
  simp [axis,v]

theorem gate_blank_at (e : Y ↪ A) (i : Option A) :
    gate e (EuclideanSpace.single none (1 : ℂ)) i =
      if i ∈ Finset.univ.map (e.trans ⟨some,Option.some_injective A⟩)
      then (((Real.sqrt (Fintype.card Y:ℝ))⁻¹ : ℝ) : ℂ) else 0 := by
  rw [gate_empty]
  cases i with
  | none => simp
  | some a => simp [flat]

end
end Frodo.Security.QuantumSlotCoins

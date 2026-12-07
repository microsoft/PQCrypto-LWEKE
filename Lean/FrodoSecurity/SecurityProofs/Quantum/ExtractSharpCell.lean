import SecurityProofs.Quantum.ExtractCell

/-! Sharp norm estimate for the commutator of cell decompression and a fiber
projector. The two off-diagonal components lie in orthogonal subspaces. -/
namespace Frodo.Security.QuantumExtract
open QuantumPuncture
open scoped Classical
open private project_sub project_smul project_inner from SecurityProofs.Quantum.ExtractCell
noncomputable section
set_option linter.unusedSectionVars false
variable {Y : Type} [Fintype Y] [Nonempty Y]
private theorem project_idem (S : Finset Y) (v : Cell Y) : project S (project S v)=project S v := by
  ext o; cases o with
  | none => rfl
  | some y => by_cases h : y∈S <;> simp [project,h]

private theorem orthogonal_parts (S : Finset Y) (u v : Cell Y) :
    inner (𝕜:=ℂ) (project S u) (v-project S v)=0 := by
  rw [inner_sub_right,project_inner,project_idem,sub_self]

private theorem split_sq (S : Finset Y) (v : Cell Y) : ‖project S v‖^2 + ‖v-project S v‖^2=‖v‖^2 := by
  have e := norm_add_sq_eq_norm_sq_add_norm_sq_of_inner_eq_zero _ _ (orthogonal_parts S v v)
  rw [add_sub_cancel] at e; simpa only [sq] using e.symm

theorem sharp_cell_commutator (S : Finset Y) (v : Cell Y) :
    ‖decompress Y (project S v) - project S (decompress Y v)‖ ≤
      (Real.sqrt 2*Real.sqrt ((S.card:ℝ)/Fintype.card Y))*‖v‖ := by
  let a := axis Y
  let x := project S a
  let y := a-x
  let u := project S v
  let w := v-u
  have xw : inner (𝕜:=ℂ) x w=0 := orthogonal_parts S a v
  have uy : inner (𝕜:=ℂ) u y=0 := orthogonal_parts S v a
  have xy : inner (𝕜:=ℂ) x y=0 := orthogonal_parts S a a
  have dot : inner (𝕜:=ℂ) x v=inner (𝕜:=ℂ) x u := by
    simpa only [w,inner_sub_right,sub_eq_zero] using xw
  have dy : inner (𝕜:=ℂ) y v=inner (𝕜:=ℂ) y w := by
    have yu := (inner_eq_zero_symm.mp uy)
    simp [w,inner_sub_right,yu]
  have eq : decompress Y (project S v)-project S (decompress Y v)=
      (inner (𝕜:=ℂ) y w) • x + (-(inner (𝕜:=ℂ) x u)) • y := by
    rw [decompress_apply,decompress_apply,project_sub,project_smul,project_inner,←dy,←dot]
    change u - (inner (𝕜:=ℂ) x v) • a - (u-(inner (𝕜:=ℂ) a v) • x) =
      (inner (𝕜:=ℂ) (a-x) v) • x + (-inner (𝕜:=ℂ) x v) • (a-x)
    rw [inner_sub_left,sub_smul,neg_smul,smul_sub]; abel
  have ortho : inner (𝕜:=ℂ) ((inner (𝕜:=ℂ) y w) • x) ((-(inner (𝕜:=ℂ) x u)) • y)=0 := by
    rw [inner_smul_left,inner_smul_right,xy];ring
  have sx : ‖x‖=Real.sqrt ((S.card:ℝ)/Fintype.card Y) := by
    rw [←project_axis_sq S,Real.sqrt_sq (norm_nonneg _)]
  have sy : ‖y‖≤Real.sqrt 2 := by
    apply Real.le_sqrt_of_sq_le
    have h := split_sq S a
    rw [axis_sq] at h
    dsimp only [y,x];linarith [sq_nonneg ‖project S a‖]
  have uv := split_sq S v
  apply (sq_le_sq₀ (norm_nonneg _) (by positivity)).mp
  have energy := norm_add_sq_eq_norm_sq_add_norm_sq_of_inner_eq_zero _ _ ortho
  simp only [←sq] at energy
  rw [eq,energy,norm_smul,norm_smul,norm_neg]
  calc
    _ ≤ (‖y‖*‖w‖*‖x‖)^2+(‖x‖*‖u‖*‖y‖)^2 := by gcongr <;> apply norm_inner_le_norm
    _ = (‖y‖*‖x‖)^2*‖v‖^2 := by rw [←uv]; change _ = (‖y‖*‖x‖)^2*(‖u‖^2+‖w‖^2);ring
    _ ≤ _ := by rw [mul_pow (Real.sqrt 2 * _)]; rw [←sx];gcongr

end
end Frodo.Security.QuantumExtract

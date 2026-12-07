import SecurityProofs.Quantum.ExtractGrowth

/-! A compressed read with a nearly physical oracle. The ordinary empty
symbol is an unphysical component. Its amplitude is unchanged by the
controlled answer write, up to a permutation of the workspace. -/
namespace Frodo.Security.QuantumExtract.LeakyGrowth
open QuantumPuncture
open scoped Classical
open private project_smul project_sub from SecurityProofs.Quantum.ExtractCell
noncomputable section
variable {Y Z : Type} [Fintype Y] [Nonempty Y] [Fintype Z]
set_option linter.unusedSectionVars false
set_option maxHeartbeats 450000

def nonePart (v : Joint Y Z) : State Z := (WithLp.equiv 2 _).symm fun z => v z none

theorem none_norm (v : Joint Y Z) : ‖nonePart v‖ ≤ ‖v‖ := by
  apply (sq_le_sq₀ (norm_nonneg _) (norm_nonneg _)).mp
  rw [PiLp.norm_sq_eq_of_L2 (fun _ : Z => ℂ),PiLp.norm_sq_eq_of_L2 (fun _ : Z => Cell Y)]
  apply Finset.sum_le_sum; intro z _
  rw [PiLp.norm_sq_eq_of_L2 (fun _ : Option Y => ℂ)]
  exact Finset.single_le_sum (fun i _ => sq_nonneg ‖v z i‖) (Finset.mem_univ none)

theorem none_raw (answer : Option Y → Equiv.Perm Z) (v : Joint Y Z) :
    ‖nonePart (raw answer v)‖=‖nonePart v‖ := by
  apply (sq_eq_sq₀ (norm_nonneg _) (norm_nonneg _)).mp
  simp only [PiLp.norm_sq_eq_of_L2 (fun _ : Z => ℂ)]
  exact (answer none).symm.sum_comp (fun z => ‖v z none‖^2)

private theorem none_axis (v : Cell Y) : inner (𝕜:=ℂ) (axis Y) v = v none - decompress Y v none := by
  rw [decompress_apply]
  simp [axis,empty,flat,sub_eq_add_neg]

private theorem D_change (S : Finset Y) (v : Joint Y Z) :
    ‖P S (D v) - P S v‖ = Real.sqrt ((S.card:ℝ)/Fintype.card Y)*‖nonePart v - nonePart (D v)‖ := by
  apply (sq_eq_sq₀ (norm_nonneg _) (by positivity)).mp
  rw [mul_pow,Real.sq_sqrt (by positivity),PiLp.norm_sq_eq_of_L2 (fun _ : Z => Cell Y),
    PiLp.norm_sq_eq_of_L2 (fun _ : Z => ℂ),Finset.mul_sum]
  apply Finset.sum_congr rfl; intro z _
  change ‖project S (decompress Y (v z)) - project S (v z)‖ ^ 2 =
    _*‖v z none - decompress Y (v z) none‖^2
  rw [←none_axis,decompress_apply,project_sub,project_smul,sub_sub_cancel_left,norm_neg,norm_smul,mul_pow,project_axis_sq]
  ring

private theorem D_growth (S : Finset Y) (v : Joint Y Z) :
    ‖P S (D v)‖ ≤ ‖P S v‖ + Real.sqrt ((S.card:ℝ)/Fintype.card Y)*(‖nonePart v‖+‖nonePart (D v)‖) := by
  have triangle := norm_sub_le (nonePart v) (nonePart (D v))
  calc
    _ ≤ ‖P S (D v) - P S v‖ + ‖P S v‖ := by simpa only [sub_add_cancel] using norm_add_le (P S (D v)-P S v) (P S v)
    _ ≤ _ := by rw [D_change,add_comm]; gcongr

theorem cell (S : Finset Y) (answer : Option Y → Equiv.Perm Z) (v : Joint Y Z) :
    ‖P S (compressed answer v)‖ ≤ ‖P S v‖+
      (2*Real.sqrt ((S.card:ℝ)/Fintype.card Y))*(‖v‖ + ‖nonePart (D v)‖) := by
  have left := D_growth S v
  have right := D_growth S (raw answer (D v))
  rw [raw_project,norm_raw,none_raw] at right
  have first := none_norm v
  have last := none_norm (D (raw answer (D v)))
  rw [norm_D,norm_raw,norm_D] at last
  have c := Real.sqrt_nonneg ((S.card:ℝ)/Fintype.card Y)
  change ‖P S (D (raw answer (D v)))‖ ≤ _
  linarith only [left,right,mul_le_mul_of_nonneg_left first c,mul_le_mul_of_nonneg_left last c]

end
end Frodo.Security.QuantumExtract.LeakyGrowth

import SecurityProofs.Quantum.ExtractQuery

/-! Growth of the marked component during decompression and during an
ordinary compressed query. The bound applies to arbitrary input states
entangled with the answer and work registers. -/
namespace Frodo.Security.QuantumExtract
open private project_smul project_sub from SecurityProofs.Quantum.ExtractCell
noncomputable section
variable {Y Z : Type} [Fintype Y] [Nonempty Y] [Fintype Z]

private theorem projected_difference (S : Finset Y) (v : Cell Y) :
    ‖project S (decompress Y v) - project S v‖ ≤
      (Real.sqrt 2*Real.sqrt ((S.card:ℝ)/Fintype.card Y))*‖v‖ := by
  rw [decompress_apply,project_sub,project_smul,sub_sub_cancel_left,norm_neg,norm_smul]
  have pa : ‖project S (axis Y)‖ = Real.sqrt ((S.card:ℝ)/Fintype.card Y) := by
    rw [←project_axis_sq S,Real.sqrt_sq (norm_nonneg _)]
  have av : ‖axis Y‖ = Real.sqrt 2 := by rw [←axis_sq (Y:=Y),Real.sqrt_sq (norm_nonneg _)]
  apply (mul_le_mul_of_nonneg_right (norm_inner_le_norm ..) (norm_nonneg _)).trans
  rw [pa,av]
  exact le_of_eq (mul_right_comm ..)

/-- A single change of representation can grow the marked norm by at most
√(2|S|/|Y|) times the norm of the joint state. -/
theorem D_growth (S : Finset Y) (v : Joint Y Z) :
    ‖P S (D v)‖ ≤ ‖P S v‖ + (Real.sqrt 2*Real.sqrt ((S.card:ℝ)/Fintype.card Y))*‖v‖ := by
  let c := Real.sqrt 2*Real.sqrt ((S.card:ℝ)/Fintype.card Y)
  have cp : 0 ≤ c := by dsimp [c]; positivity
  have moved : ‖P S (D v) - P S v‖ ≤ c*‖v‖ := by
    apply (sq_le_sq₀ (norm_nonneg _) (mul_nonneg cp (norm_nonneg _))).mp
    rw [mul_pow,PiLp.norm_sq_eq_of_L2 (fun _ : Z => Cell Y),PiLp.norm_sq_eq_of_L2 (fun _ : Z => Cell Y),Finset.mul_sum]
    apply Finset.sum_le_sum
    intro z _
    change ‖project S (decompress Y (v z)) - project S (v z)‖ ^ 2 ≤ c ^ 2 * ‖v z‖ ^ 2
    simpa only [mul_pow] using (sq_le_sq₀ (norm_nonneg _) (mul_nonneg cp (norm_nonneg _))).mpr (projected_difference S (v z))
  calc
    _ = ‖P S v + (P S (D v)-P S v)‖ := by rw [add_sub_cancel]
    _ ≤ _ := (norm_add_le _ _).trans (add_le_add_right moved _)

omit [Nonempty Y] [Fintype Z] in
theorem raw_project (S : Finset Y) (f : Option Y → Equiv.Perm Z) (v : Joint Y Z) :
    P S (raw f v) = raw f (P S v) := by
  classical
  ext z o
  cases o with
  | none => rfl
  | some y => by_cases hy : y ∈ S <;> simp [P,lift,project,raw,hy]

/-- Decompress, apply the answer permutation controlled by the stored
value, and recompress. The two changes of representation account for the
factor two. -/
theorem compressed_growth (S : Finset Y) (answer : Option Y → Equiv.Perm Z) (v : Joint Y Z) :
    ‖P S (compressed answer v)‖ ≤ ‖P S v‖ +
      (2*Real.sqrt 2*Real.sqrt ((S.card:ℝ)/Fintype.card Y))*‖v‖ := by
  have h := D_growth S (raw answer (D v))
  rw [raw_project,norm_raw,norm_raw,norm_D] at h
  change ‖P S (D (raw answer (D v)))‖ ≤ _
  linarith only [h,D_growth S v]

end
end Frodo.Security.QuantumExtract

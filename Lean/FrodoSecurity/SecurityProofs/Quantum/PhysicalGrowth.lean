import SecurityProofs.Quantum.DecapSequenceGrowthBound

/-! An ordinary random-oracle table has no missing entries. At an addressed
cell this removes the square-root-of-two loss in each representation change
before any private extraction has measured the compressed database. -/
namespace Frodo.Security.QuantumExtract.Physical
open QuantumPuncture
open private QuantumExtract.project_sub QuantumExtract.project_smul from SecurityProofs.Quantum.ExtractCell
open private MarkedDB.accumulate MarkedDB.elsewhere from SecurityProofs.Quantum.ExtractMarked
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
variable {X Y Z : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z]

private theorem coord (v : Cell Y) : ‖v none‖ ≤ ‖v‖ := by
  apply (sq_le_sq₀ (norm_nonneg _) (norm_nonneg _)).mp
  rw [PiLp.norm_sq_eq_of_L2]
  exact Finset.single_le_sum (f:=fun i : Option Y => ‖v i‖^2) (fun i _ => sq_nonneg _) (Finset.mem_univ none)

private theorem coefficient (v : Cell Y) (physical : v none = 0 ∨ decompress Y v none = 0) :
    ‖inner (𝕜:=ℂ) (axis Y) v‖ ≤ ‖v‖ := by
  have cell : decompress Y v none = v none - inner (𝕜:=ℂ) (axis Y) v := by
    simp [decompress_apply,axis,empty,flat]
  rcases physical with h | h
  · rw [h,zero_sub] at cell
    simpa only [cell,norm_neg,LinearIsometryEquiv.norm_map] using coord (decompress Y v)
  · rw [h,eq_comm,sub_eq_zero] at cell
    rw [←cell]
    exact coord v

private theorem difference (S : Finset Y) (v : Cell Y) (physical : v none = 0 ∨ decompress Y v none = 0) :
    ‖project S (decompress Y v) - project S v‖ ≤ Real.sqrt ((S.card:ℝ)/Fintype.card Y)*‖v‖ := by
  rw [decompress_apply,QuantumExtract.project_sub,QuantumExtract.project_smul,sub_sub_cancel_left,norm_neg,norm_smul,
    ←Real.sqrt_sq (norm_nonneg (project S (axis Y))),project_axis_sq,mul_comm]
  exact mul_le_mul_of_nonneg_left (coefficient v physical) (Real.sqrt_nonneg _)

private theorem d_growth (S : Finset Y) (v : Joint Y Z)
    (physical : ∀ z, v z none = 0 ∨ decompress Y (v z) none = 0) :
    ‖P S (D v)‖ ≤ ‖P S v‖ + Real.sqrt ((S.card:ℝ)/Fintype.card Y)*‖v‖ := by
  let c := Real.sqrt ((S.card:ℝ)/Fintype.card Y)
  have moved : ‖P S (D v) - P S v‖ ≤ c*‖v‖ := by
    apply (sq_le_sq₀ (norm_nonneg _) (mul_nonneg (Real.sqrt_nonneg _) (norm_nonneg _))).mp
    rw [mul_pow,PiLp.norm_sq_eq_of_L2 (fun _ : Z => Cell Y),PiLp.norm_sq_eq_of_L2 (fun _ : Z => Cell Y),Finset.mul_sum]
    apply Finset.sum_le_sum; intro z _
    change ‖project S (decompress Y (v z)) - project S (v z)‖ ^ 2 ≤ c ^ 2 * ‖v z‖ ^ 2
    simpa only [mul_pow] using (sq_le_sq₀ (norm_nonneg _) (mul_nonneg (Real.sqrt_nonneg _) (norm_nonneg _))).mpr
      (difference S (v z) (physical z))
  calc
    _ = ‖P S v + (P S (D v)-P S v)‖ := by rw [add_sub_cancel]
    _ ≤ _ := (norm_add_le _ _).trans (add_le_add_right moved _)

theorem compressed_growth (S : Finset Y) (answer : Option Y → Equiv.Perm Z) (v : Joint Y Z)
    (physical : ∀ z, decompress Y (v z) none = 0) :
    ‖P S (compressed answer v)‖ ≤ ‖P S v‖ + (2*Real.sqrt ((S.card:ℝ)/Fintype.card Y))*‖v‖ := by
  have after (z : Z) : raw answer (D v) z none = 0 := physical ((answer none).symm z)
  have h := d_growth S (raw answer (D v)) (fun z => Or.inl (after z))
  rw [raw_project,norm_raw,norm_raw,norm_D] at h
  change ‖P S (D (raw answer (D v)))‖ ≤ _
  linarith only [h,d_growth S v (fun z => Or.inr (physical z))]

theorem query_growth (S : X → Finset Y) (ε : ℝ) (cap : ∀ x, (S x).card/(Fintype.card Y:ℝ) ≤ ε)
    (a : X → Option Y → Equiv.Perm Z) (v : MarkedDB.V X Y Z)
    (physical : ∀ b z, decompress Y (v b z) none = 0) :
    ‖MarkedDB.mask S (MarkedDB.query a v)‖ ≤ ‖MarkedDB.mask S v‖ + (2*Real.sqrt ε)*‖v‖ := by
  apply MarkedDB.accumulate _ _ _ _ (by positivity)
  intro b
  by_cases h : MarkedDB.elsewhere S b
  · simp only [MarkedDB.mask,WithLp.equiv_symm_apply,PiLp.toLp_apply,h,if_true,MarkedDB.query,compressed,norm_D,norm_raw]
    exact le_add_of_nonneg_right (by positivity)
  · simp only [MarkedDB.mask,WithLp.equiv_symm_apply,PiLp.toLp_apply,h,if_false,MarkedDB.query]
    exact (compressed_growth (S b.1) (a b.1) (v b) (physical b)).trans (add_le_add_right
      (mul_le_mul_of_nonneg_right (mul_le_mul_of_nonneg_left (Real.sqrt_le_sqrt (cap b.1)) (by norm_num)) (norm_nonneg _)) _)

end
end Frodo.Security.QuantumExtract.Physical

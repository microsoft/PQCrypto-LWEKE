import SecurityProofs.Quantum.Figure5.AdaptiveLoosePlant

/-! Remove occupancy at a randomly chosen challenge cell before transporting
its planted value through a measured continuation. -/
namespace Frodo.Security.QuantumChallengeCell
open QuantumPuncture QuantumExtract Figure5MixtureSecurity
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
open private QuantumChallengeCell.decompose_cell from SecurityProofs.Quantum.ChallengeFresh
open private QuantumChallengeCell.amp_sq from SecurityProofs.Quantum.ChallengeFramed
open private QuantumDecapInstrument.Measured.diff_sum from SecurityProofs.Quantum.ClassicalDecapTree
variable {A X Y Z : Type} [Fintype A] [Nonempty A] [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z]

theorem vacancy_norm (x : X) (v : State (Z × DB X Y)) : ‖vacant x v‖≤‖v‖ := by
  apply (sq_le_sq₀ (norm_nonneg _) (norm_nonneg _)).mp
  rw [PiLp.norm_sq_eq_of_L2,PiLp.norm_sq_eq_of_L2]
  apply Finset.sum_le_sum
  rintro ⟨z,db⟩ _
  by_cases e : db x=none <;> simp [vacant,e,sq_nonneg]

theorem vacancy_gap (a : A ↪ X) (q : ℕ) (v : State (Z × DB X Y))
    (sparse : ∀ db z, q < (Finset.univ.filter (fun x => db x ≠ none)).card → v (z,db)=0)
    (score : A → Y → State (Z × DB X Y) → ℝ)
    (stable : ∀ i y u w, |score i y u-score i y w| ≤ (‖u‖+‖w‖)*‖u-w‖) :
    |mean (PMF.uniformOfFintype A) (fun i => ∑ y, score i y (sampleFrame (a i) y v)) -
     mean (PMF.uniformOfFintype A) (fun i => ∑ y, score i y (sampleFrame (a i) y (vacant (a i) v)))| ≤
      (2*Real.sqrt ((q:ℝ)/Fintype.card A))*‖v‖^2 := by
  let μ := PMF.uniformOfFintype A
  let e := fun i => ‖occupied (a i) v‖
  have atI (i : A) :
      |(∑ y,score i y (sampleFrame (a i) y v))-
       ∑ y,score i y (sampleFrame (a i) y (vacant (a i) v))| ≤ (2*‖v‖)*e i := by
    have per (y : Y) :
        |score i y (sampleFrame (a i) y v)-score i y (sampleFrame (a i) y (vacant (a i) v))|
          ≤ (Fintype.card Y:ℝ)⁻¹*((2*‖v‖)*e i) := by
      apply (stable ..).trans
      have sub : v-vacant (a i) v=occupied (a i) v := by
        calc
          _ = (vacant (a i) v + occupied (a i) v)-vacant (a i) v := congrArg (·-vacant (a i) v) (QuantumChallengeCell.decompose_cell (a i) v)
          _ = _ := by abel
      simp only [sampleFrame,←smul_sub,←map_sub,sub,norm_smul,LinearIsometryEquiv.norm_map]
      rw [←mul_add,show ‖amplitude Y‖*(_+_)*(‖amplitude Y‖*‖occupied (a i) v‖) =
        ‖amplitude Y‖^2*((‖v‖+‖vacant (a i) v‖)*e i) by dsimp [e]; ring,QuantumChallengeCell.amp_sq]
      gcongr
      linarith [vacancy_norm (a i) v]
    apply (QuantumDecapInstrument.Measured.diff_sum ..).trans (Finset.sum_le_sum (fun y _ => per y) |>.trans_eq ?_)
    simp [Finset.sum_const,nsmul_eq_mul,←mul_assoc]
  have hav := (QuantumPuncture.mean_abs_diff μ _ _).trans (mean_mono μ fun i _ => atI i)
  rw [mean_scale] at hav
  have sq : mean μ (fun i => e i^2) ≤ ((q:ℝ)/Fintype.card A)*‖v‖^2 := by
    simp only [mean,μ,PMF.uniformOfFintype_apply,ENNReal.toReal_inv,ENNReal.toReal_natCast,←Finset.mul_sum]
    apply (mul_le_mul_of_nonneg_left (sum_occupied a q v sparse) (by positivity : 0≤(Fintype.card A:ℝ)⁻¹)).trans_eq
    ring
  have j := (mean_sqrt μ (fun i => e i^2) (fun _ => sq_nonneg _)).trans (Real.sqrt_le_sqrt sq)
  simp only [e,Real.sqrt_sq (norm_nonneg _)] at j
  rw [Real.sqrt_mul (by positivity),Real.sqrt_sq (norm_nonneg _)] at j
  exact hav.trans ((mul_le_mul_of_nonneg_left j (by positivity : 0≤2*‖v‖)).trans_eq (by ring))

end
end Frodo.Security.QuantumChallengeCell

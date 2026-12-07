import SecurityProofs.Quantum.ChallengeContinue

/-! Continuation probabilities for subnormalized challenge histories. -/
namespace Frodo.Security.QuantumChallengeCell
open QuantumPuncture QuantumExtract Figure5MixtureSecurity
open scoped Classical
open private read_total from SecurityProofs.Quantum.ChallengeFresh
open private frame_total from SecurityProofs.Quantum.ChallengeFramed
open private QuantumDecapInstrument.Measured.diff_sum from SecurityProofs.Quantum.ClassicalDecapTree
noncomputable section
variable {A X Y Z : Type} [Fintype A] [Nonempty A] [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z]

theorem weighted_gap (a : A ↪ X) (q : ℕ) (v : State (Z × DB X Y))
    (sparse : ∀ db z, q < (Finset.univ.filter (fun x => db x ≠ none)).card → v (z,db)=0)
    (score : A → Y → State (Z × DB X Y) → ℝ)
    (stable : ∀ i y u w, |score i y u-score i y w| ≤ (‖u‖+‖w‖)*‖u-w‖) :
    |mean (PMF.uniformOfFintype A) (fun i => ∑ y, score i y (readBranch (a i) y v)) -
     mean (PMF.uniformOfFintype A) (fun i => ∑ y, score i y (sampleFrame (a i) y v))| ≤
      (2*Real.sqrt (4/(Fintype.card Y:ℝ) + 8*(q:ℝ)/Fintype.card A))*‖v‖^2 := by
  let u := fun i y => readBranch (a i) y v
  let w := fun i y => sampleFrame (a i) y v
  let d := fun i => ∑ y, ‖u i y-w i y‖^2
  let K := 4/(Fintype.card Y:ℝ) + 8*(q:ℝ)/Fintype.card A
  have bound (i : A) : |(∑ y, score i y (u i y))-(∑ y, score i y (w i y))| ≤ (2*‖v‖)*Real.sqrt (d i) := by
    apply (QuantumDecapInstrument.Measured.diff_sum ..).trans
    apply (Finset.sum_le_sum (fun y _ => stable i y (u i y) (w i y))).trans
    have ub : Real.sqrt (∑ y, ‖u i y‖^2) ≤ ‖v‖ := (Real.sqrt_le_sqrt (read_total (a i) v)).trans_eq (Real.sqrt_sq (norm_nonneg _))
    have wb : Real.sqrt (∑ y, ‖w i y‖^2) = ‖v‖ := by rw [show (∑ y, ‖w i y‖^2)=‖v‖^2 from frame_total _ _,Real.sqrt_sq (norm_nonneg _)]
    have l := Real.sum_mul_le_sqrt_mul_sqrt Finset.univ (fun y => ‖u i y‖) (fun y => ‖u i y-w i y‖)
    have r := Real.sum_mul_le_sqrt_mul_sqrt Finset.univ (fun y => ‖w i y‖) (fun y => ‖u i y-w i y‖)
    have l' := l.trans (mul_le_mul_of_nonneg_right ub (Real.sqrt_nonneg _))
    rw [wb] at r
    simp only [add_mul,Finset.sum_add_distrib]
    dsimp only [d]; linarith
  let μ := PMF.uniformOfFintype A
  apply (mean_abs_diff μ _ _).trans
  apply (mean_mono μ (fun i _ => bound i)).trans
  rw [mean_scale]
  have root := (mean_sqrt μ d (fun i => Finset.sum_nonneg (fun y _ => sq_nonneg _))).trans
    (Real.sqrt_le_sqrt (fresh_frame a q v sparse))
  change _ ≤ Real.sqrt (K*‖v‖^2) at root
  rw [Real.sqrt_mul (show 0≤K by unfold K; positivity),Real.sqrt_sq (norm_nonneg _)] at root
  exact (mul_le_mul_of_nonneg_left root (by positivity : 0≤2*‖v‖)).trans_eq (by dsimp [K]; ring)
end
end Frodo.Security.QuantumChallengeCell

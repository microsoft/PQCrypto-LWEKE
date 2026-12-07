import SecurityProofs.Quantum.ChallengeOccupancy

/-! Approximation by the independently sampled frame used in the extractable
CPA reduction, including the finite-cell normalization error. The other cells
and the workspace retain their full joint state. -/
namespace Frodo.Security.QuantumChallengeCell
open QuantumPuncture QuantumExtract Figure5MixtureSecurity
open scoped Classical
noncomputable section
set_option maxHeartbeats 850000
set_option maxRecDepth 5500
set_option linter.unusedSectionVars false
variable {A X Y Z : Type} [Fintype A] [Nonempty A] [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z]

def sampleFrame (x : X) (y : Y) (v : State (Z × DB X Y)) : State (Z × DB X Y) :=
  amplitude Y • frame x y v

private abbrev Rest (X Y : Type) (x : X) := {i : X // i ≠ x} → Option Y

private theorem patch (x : X) (d : Rest X Y x) (o k : Option Y) :
    Function.update (dbSplit x (d,o)) x k = dbSplit x (d,k) := by
  funext i; by_cases eq : i=x <;> simp [dbSplit,eq,Function.update]

private theorem row (x : X) (y : Y) (v : State (Z × DB X Y)) (z : Z) (d : Rest X Y x) (i : Option Y) :
    frame x y (vacant x v) (z,dbSplit x (d,i)) = stored y i * v (z,dbSplit x (d,none)) := by
  rw [frame_at]
  have atx : dbSplit x (d,i) x=i := by simp [dbSplit]
  simp only [swapDB,atx,patch]
  by_cases e : i=some y
  · simp [e,vacant,dbSplit,stored,PiLp.single_apply]
  · have ne : Equiv.swap none (some y) i ≠ none := fun eq => e (by simpa using congrArg (Equiv.swap none (some y)) eq)
    simp [vacant,dbSplit,ne,stored,PiLp.single_apply,e,Ne.symm e]

private theorem switch_row (x : X) (y : Y) (v : State (Z × DB X Y)) (z : Z) (d : Rest X Y x) (i : Option Y) :
    switchCell x (frame x y (vacant x v)) (z,dbSplit x (d,i)) =
      decompress Y (stored y) i * v (z,dbSplit x (d,none)) := by
  rw [switchCell,act_apply,cellGate_at,matrix_action]
  have atx : dbSplit x (d,i) x=i := by simp [dbSplit]
  simp only [WithLp.equiv_symm_apply,PiLp.toLp_apply,atx,patch,row,Finset.sum_mul,mul_assoc]

private theorem sections (x : X) (v : State (Z × DB X Y)) :
    ‖v‖^2 = ∑ z, ∑ d : Rest X Y x, ∑ o, ‖v (z,dbSplit x (d,o))‖^2 := by
  rw [PiLp.norm_sq_eq_of_L2,Fintype.sum_prod_type]
  apply Finset.sum_congr rfl; intro z _
  rw [←(dbSplit (Y:=Y) x).sum_comp (fun db => ‖v (z,db)‖^2),Fintype.sum_prod_type]

theorem vacancy_frame_error (x : X) (y : Y) (v : State (Z × DB X Y)) :
    ‖switchCell x (frame x y (vacant x v))-frame x y (vacant x v)‖^2 =
      (2/(Fintype.card Y:ℝ))*‖vacant x v‖^2 := by
  rw [sections x,sections x (vacant x v),Finset.mul_sum]
  apply Finset.sum_congr rfl; intro z _
  rw [Finset.mul_sum]
  apply Finset.sum_congr rfl; intro d _
  have base : (∑ o, ‖vacant x v (z,dbSplit x (d,o))‖^2) = ‖v (z,dbSplit x (d,none))‖^2 := by
    simp [vacant,dbSplit,apply_ite]
  rw [base,←conditioned_distance_sq y,PiLp.norm_sq_eq_of_L2 (fun _ : Option Y => ℂ),Finset.sum_mul]
  apply Finset.sum_congr rfl; intro o _
  simp only [PiLp.sub_apply,switch_row,row,←sub_mul,norm_mul,mul_pow]

open private decompose_cell read_add read_total from SecurityProofs.Quantum.ChallengeFresh

private theorem amp_sq : ‖amplitude Y‖^2 = (Fintype.card Y:ℝ)⁻¹ := by
  simp [amplitude,Complex.norm_real,Real.norm_eq_abs,sq_abs,inv_pow,Real.sq_sqrt]

private theorem frame_total (x : X) (v : State (Z × DB X Y)) :
    ∑ y, ‖sampleFrame x y v‖^2 = ‖v‖^2 := by
  have pos : (Fintype.card Y:ℝ)≠0 := by exact_mod_cast Fintype.card_ne_zero
  simp [sampleFrame,norm_smul,mul_pow,amp_sq,←mul_assoc,pos]

private theorem sq_diff (a b : State (Z × DB X Y)) : ‖a-b‖^2 ≤ 2*(‖a‖^2+‖b‖^2) := by
  have := pow_le_pow_left₀ (norm_nonneg _) (norm_sub_le a b) 2
  nlinarith [sq_nonneg (‖a‖-‖b‖)]

theorem frame_error (x : X) (v : State (Z × DB X Y)) :
    ∑ y, ‖readBranch x y v-sampleFrame x y v‖^2 ≤
      4/(Fintype.card Y:ℝ)*‖v‖^2 + 8*‖occupied x v‖^2 := by
  let a := vacant x v
  let b := occupied x v
  let diff := fun y (w : State (Z × DB X Y)) => readBranch x y w-sampleFrame x y w
  have split (y : Y) : diff y v = diff y a+diff y b := by
    apply (congrArg (diff y) (decompose_cell x v)).trans
    simp only [diff,read_add,sampleFrame,map_add,smul_add,a,b]; abel
  have dirty := Finset.sum_le_sum (s:=Finset.univ) (fun y _ => sq_diff (readBranch x y b) (sampleFrame x y b))
  rw [←Finset.mul_sum,Finset.sum_add_distrib,frame_total] at dirty
  have clean (y : Y) : ‖diff y a‖^2 = (Fintype.card Y:ℝ)⁻¹ * (2/Fintype.card Y * ‖a‖^2) := by
    simp only [diff,a,read_vacant,independent,sampleFrame,←smul_sub,norm_smul,mul_pow,amp_sq,vacancy_frame_error]
  have each (y : Y) : ‖diff y v‖^2 ≤ 2*(‖diff y a‖^2+‖diff y b‖^2) := by
    rw [split]
    simpa only [sub_neg_eq_add,norm_neg] using sq_diff (diff y a) (-(diff y b))
  apply (Finset.sum_le_sum (fun y _ => each y)).trans
  rw [←Finset.mul_sum,Finset.sum_add_distrib]
  have pos : (Fintype.card Y:ℝ)≠0 := by exact_mod_cast Fintype.card_ne_zero
  simp only [clean,Finset.sum_const,Finset.card_univ,nsmul_eq_mul,←mul_assoc,mul_inv_cancel₀ pos,one_mul]
  have cap : ‖a‖^2 ≤ ‖v‖^2 := by
    simp only [PiLp.norm_sq_eq_of_L2]; apply Finset.sum_le_sum; rintro ⟨z,db⟩ _
    by_cases e : db x=none <;> simp [a,vacant,e]
  have mass := mul_le_mul_of_nonneg_left cap (show 0 ≤ 2/(Fintype.card Y:ℝ) by positivity)
  change 2*(2/(Fintype.card Y:ℝ)*‖a‖^2+(∑ y, ‖readBranch x y b-sampleFrame x y b‖^2)) ≤ 4/(Fintype.card Y:ℝ)*‖v‖^2+8*‖b‖^2
  simp only [div_eq_mul_inv] at mass ⊢
  linarith [read_total x b]

/-- Error for the actual independent challenge-frame replacement, averaged
over a hidden address. This bound can be summed over unnormalized histories. -/
theorem fresh_frame (a : A ↪ X) (q : ℕ) (v : State (Z × DB X Y))
    (sparse : ∀ db z, q < (Finset.univ.filter (fun x => db x ≠ none)).card → v (z,db)=0) :
    mean (PMF.uniformOfFintype A)
        (fun i => ∑ y, ‖readBranch (a i) y v-sampleFrame (a i) y v‖^2) ≤
      (4/(Fintype.card Y:ℝ) + 8*(q:ℝ)/Fintype.card A)*‖v‖^2 := by
  have h := mean_mono (PMF.uniformOfFintype A) (fun i _ => frame_error (a i) v)
  rw [mean_add,const_mean,mean_scale] at h
  have occ := sum_occupied a q v sparse
  have bound : mean (PMF.uniformOfFintype A) (fun i => ‖occupied (a i) v‖^2) ≤
      (Fintype.card A:ℝ)⁻¹ * ((q:ℝ)*‖v‖^2) := by
    simp only [mean,PMF.uniformOfFintype_apply,ENNReal.toReal_inv,ENNReal.toReal_natCast,←Finset.mul_sum]
    exact mul_le_mul_of_nonneg_left occ (by positivity)
  exact h.trans ((add_le_add_right (mul_le_mul_of_nonneg_left bound (by norm_num : (0:ℝ)≤8)) _).trans_eq (by ring))

end
end Frodo.Security.QuantumChallengeCell

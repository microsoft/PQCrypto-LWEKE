import SecurityProofs.Lattice.DGSFiber
import SecurityProofs.Lattice.Separable
import Mathlib.Analysis.Real.Pi.Bounds

/-! A binary word budget for replies of the discrete-Gaussian oracle.
This applies directly to the integer coordinates of the returned lattice
point, for any invertible basis and any positive width. -/
namespace Frodo.Security.Lattice.BDDOracleWords
open MeasureTheory BDDBasisMetric BDDDGSFiber BDDRankOne
open scoped ENNReal BigOperators
noncomputable section
set_option maxHeartbeats 500000
variable {n : ℕ}

private theorem one_dim {a : ℝ} (ha : 0<a) : (∑' z, dualWeight a z) ≤ 1+2/a := by
  rw [(dual_summable ha).tsum_eq_add_tsum_ite 0]
  change dualWeight a 0 + dualTail a ≤ _
  simp only [dualWeight,Int.cast_zero,zero_pow (by decide : 2≠0),mul_zero,Real.exp_zero]
  apply add_le_add_right
  apply (BDDSeparable.dual_le_geometric ha).trans
  let x := Real.pi*a
  have hx : 0<x := mul_pos Real.pi_pos ha
  have ep := Real.exp_pos x
  have big := Real.add_one_le_exp x
  have small : 0<1-Real.exp (-x) := sub_pos.mpr (Real.exp_lt_one_iff.mpr (by linarith))
  unfold BDDSeparable.geoTail
  rw [show -Real.pi*a = -x by dsimp [x]; ring]
  apply (div_le_div_iff₀ small ha).mpr
  rw [Real.exp_neg]
  have xa : a≤x := by dsimp [x]; nlinarith [Real.pi_gt_three,mul_nonneg (by linarith [Real.pi_gt_three] : 0≤Real.pi-1) ha.le]
  field_simp [ep.ne']
  linarith

private theorem normalized_le (D : E n ≃L[ℝ] E n) {R : ℝ} (hr : 0<R) (k : IVec n) :
    ((law D R hr) k).toReal ≤ weight D R k := by
  have zero : ints (0 : IVec n)=0 := by ext i; simp [ints,coords]
  have h := ENNReal.le_tsum (f:=fun z => ENNReal.ofReal (weight D R z)) (0 : IVec n)
  change _ ≤ normalizer D R at h
  simp only [weight,zero,map_zero,norm_zero,zero_pow (by decide : 2≠0),mul_zero,zero_div,Real.exp_zero,ENNReal.ofReal_one] at h
  rw [law_apply,ENNReal.toReal_mul,ENNReal.toReal_inv,ENNReal.toReal_ofReal (show 0≤weight D R k from (Real.exp_pos _).le)]
  apply mul_le_of_le_one_right (Real.exp_pos _).le
  apply inv_le_one_of_one_le₀
  exact (show (1:ℝ) = (1:ℝ≥0∞).toReal from rfl).le.trans (ENNReal.toReal_mono (normalizer_ne_top D R hr) h)

private theorem coord_sum (k : IVec n) : (∑ i, (k i:ℝ)^2) = ‖ints k‖^2 := by
  rw [PiLp.norm_sq_eq_of_L2]; simp only [Real.norm_eq_abs,sq_abs]; rfl

/-- All basis coordinates below this cutoff have an encoding with
s+ceil(log₂(1+t+n(3+2s))) magnitude bits, up to the endpoint bit. -/
def cutoff (n s t : ℕ) : ℕ := 2^s*(1+t+(3+2*s)*n)

theorem overflow (D : E n ≃L[ℝ] E n) {R : ℝ} (hr : 0<R) (s t : ℕ)
    (scale : max 1 ‖D.symm.toContinuousLinearMap‖*R ≤ (2:ℝ)^s) :
    (law D R hr).toMeasure.real {k | ∃ i, cutoff n s t ≤ (k i).natAbs} ≤ ((2:ℝ)^t)⁻¹ := by
  classical
  let S : ℝ := 2^s
  let T := 1+t+(3+2*s)*n
  let a := 1/(2*S^2)
  have hs : 0<S := by dsimp [S]; positivity
  have hs1 : 1≤S := one_le_pow₀ (by norm_num) 
  have ha : 0<a := by dsimp [a]; positivity
  let good := fun k : IVec n => Renyi.tapeMass n (dualWeight a) k
  have mass := Renyi.hasSum_tapeMass n (fun z => (Real.exp_pos _).le) (dual_summable ha).hasSum
  have norm_bound (k : IVec n) : ‖ints k‖/S ≤ ‖D (ints k)‖/R := by
    apply (div_le_div_iff₀ hs hr).mpr
    have h : ‖ints k‖ ≤ ‖D.symm.toContinuousLinearMap‖*‖D (ints k)‖ := by
      simpa using D.symm.toContinuousLinearMap.le_opNorm (D (ints k))
    have m := (mul_le_mul_of_nonneg_right (le_max_right 1 _) hr.le).trans scale
    calc _ ≤ (‖D.symm.toContinuousLinearMap‖*‖D (ints k)‖)*R := mul_le_mul_of_nonneg_right h hr.le
         _ = ‖D (ints k)‖*(‖D.symm.toContinuousLinearMap‖*R) := by ring
         _ ≤ _ := mul_le_mul_of_nonneg_left m (norm_nonneg _)
  let event : Set (IVec n) := {k | ∃ i, cutoff n s t ≤ (k i).natAbs}
  let atom := fun k : IVec n => ((law D R hr) k).toReal
  have point (k : IVec n) : event.indicator atom k ≤ ((2:ℝ)^T)⁻¹*good k := by
    by_cases h : k∈event
    · rw [Set.indicator_of_mem h]
      obtain ⟨i,hi⟩ := h
      have ci : (k i : ℝ)^2 ≤ ‖ints k‖^2 := by
        rw [←coord_sum]; exact Finset.single_le_sum (fun j _ => sq_nonneg (k j:ℝ)) (Finset.mem_univ i)
      have cut : S*(T:ℝ) ≤ |(k i:ℝ)| := by
        change (2^s*T:ℕ) ≤ _ at hi
        calc S*(T:ℝ) ≤ (((k i).natAbs:ℕ):ℝ) := by dsimp [S]; exact_mod_cast hi
             _ = |(k i:ℝ)| := by cases k i <;> simp <;> rw [abs_of_nonpos (by linarith [Nat.cast_nonneg (α:=ℝ) ‹ℕ›])] <;> ring
      have lo : (T:ℝ) ≤ ‖ints k‖/S := by
        apply (le_div_iff₀ hs).mpr
        have absnorm : |(k i:ℝ)| ≤ ‖ints k‖ := by nlinarith [sq_abs (k i:ℝ),abs_nonneg (k i:ℝ),norm_nonneg (ints k)]
        linarith
      have exp1 : Real.exp (-(T:ℝ)) ≤ ((2:ℝ)^T)⁻¹ := by
        rw [Real.exp_neg,inv_le_inv₀ (Real.exp_pos _) (by positivity)]
        simpa only [←Nat.cast_mul,←Real.exp_nat_mul,mul_one] using
          pow_le_pow_left₀ (by norm_num : (0:ℝ)≤2) (show 2≤Real.exp 1 by linarith [Real.add_one_le_exp (1:ℝ)]) T
      have big : 1≤(T:ℝ) := by exact_mod_cast (show 1≤T by dsimp [T]; omega)
      have zn := pow_le_pow_left₀ (div_nonneg (norm_nonneg _) hs.le) (norm_bound k) 2
      have tm := pow_le_pow_left₀ (by positivity : 0≤(T:ℝ)) lo 2
      have cutexp : -Real.pi*(‖D (ints k)‖^2/R^2) ≤ -(T:ℝ)-Real.pi*a*‖ints k‖^2 := by
        rw [div_pow] at zn tm
        have pi3 := Real.pi_gt_three
        have h₁ : (T:ℝ) ≤ (Real.pi/2)*(‖ints k‖^2/S^2) := by
          nlinarith [mul_nonneg (by linarith : 0≤Real.pi/2-1) (div_nonneg (sq_nonneg ‖ints k‖) (sq_nonneg S)),mul_nonneg (sub_nonneg.mpr big) (by positivity : 0≤(T:ℝ))]
        have h₂ := mul_le_mul_of_nonneg_left zn Real.pi_pos.le
        rw [div_pow] at h₂
        dsimp [a]; linarith only [h₁,h₂,show Real.pi*(1/(2*S^2))*‖ints k‖^2 = (Real.pi/2)*(‖ints k‖^2/S^2) by ring]
      calc
        _ ≤ weight D R k := normalized_le D hr k
        _ ≤ Real.exp (-(T:ℝ))*good k := by
          simp only [good,Renyi.tapeMass,dualWeight,weight,←Real.exp_sum,←Finset.mul_sum,coord_sum,←Real.exp_add,Real.exp_le_exp]
          convert cutexp using 1 <;> ring
        _ ≤ _ := mul_le_mul_of_nonneg_right exp1 (Finset.prod_nonneg fun _ _ => (Real.exp_pos _).le)
    · rw [Set.indicator_of_notMem h]; exact mul_nonneg (by positivity) (Finset.prod_nonneg fun _ _ => (Real.exp_pos _).le)
  have band : (∑' x, dualWeight a x) ≤ (2:ℝ)^(3+2*s) := by
    apply (one_dim ha).trans
    have eq : (2:ℝ)^(3+2*s) = 8*S^2 := by
      dsimp [S]; rw [pow_add,mul_comm 2 s,pow_mul]; norm_num
    rw [eq]; dsimp [a]; rw [div_div_eq_mul_div]; simp only [div_one]
    nlinarith [mul_self_le_mul_self (by norm_num : (0:ℝ)≤1) hs1]
  have sumR : Summable (fun k => ((2:ℝ)^T)⁻¹*good k) := mass.summable.mul_left _
  have nnI (k) : 0≤event.indicator atom k := by
    by_cases h : k∈event <;> simp [h,Set.indicator,atom,ENNReal.toReal_nonneg]
  have cost := (Summable.of_nonneg_of_le nnI point sumR).tsum_le_tsum point sumR
  have exact_prob : (law D R hr).toMeasure.real event = ∑' k, event.indicator atom k := by
    rw [MeasureTheory.Measure.real,PMF.toMeasure_apply _ (MeasurableSet.of_discrete),ENNReal.tsum_toReal_eq]
    · apply tsum_congr; intro k; by_cases h : k∈event <;> simp [atom,Set.indicator,h]
    · intro k; by_cases h : k∈event <;> simp [h,Set.indicator,PMF.apply_ne_top]
  have sumgood : (∑' k,good k) = (∑' x, dualWeight a x)^n := mass.tsum_eq
  rw [←exact_prob,tsum_mul_left,sumgood] at cost
  apply cost.trans
  apply (mul_le_mul_of_nonneg_left (pow_le_pow_left₀ (tsum_nonneg fun _ => (Real.exp_pos _).le) band n) (by positivity)).trans
  rw [←pow_mul,show (2:ℝ)^T = 2*2^t*2^((3+2*s)*n) by dsimp [T]; rw [pow_add,pow_add,pow_one]]
  have hz : (0:ℝ)<2^((3+2*s)*n) := by positivity
  have ht : (0:ℝ)<2^t := by positivity
  simp only [mul_inv_rev]
  field_simp [hz.ne', ht.ne']
  nlinarith [mul_pos hz ht]

end
end Frodo.Security.Lattice.BDDOracleWords

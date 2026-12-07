import SecurityProofs.Quantum.ClassicalDecapCoupling
import SecurityProofs.Quantum.ChallengeWeighted

/-! Composing a local hidden-tag query disturbance with an adaptive
continuation on subnormalized states. The reference branches are independent
of the hidden tag and need no lower bound on their individual probabilities. -/
namespace Frodo.Security.QuantumMeasuredPerturbation
open Figure5MixtureSecurity
open private QuantumDecapInstrument.Measured.transfer from SecurityProofs.Quantum.ClassicalDecapCoupling
open private QuantumDecapInstrument.Measured.diff_sum from SecurityProofs.Quantum.ClassicalDecapTree
noncomputable section
variable {K O E : Type} [Fintype K] [Nonempty K] [Fintype O] [NormedAddCommGroup E]

def Stable (s : E → ℝ) := ∀ v w, |s v-s w| ≤ (‖v‖+‖w‖)*‖v-w‖

theorem measured_step (v : E) (U : K → O → E) (V : O → E)
    (S R : K → O → E → ℝ) (c : ℝ)
    (nu : ∀ k, ∑ o, ‖U k o‖^2=‖v‖^2) (nv : ∑ o, ‖V o‖^2=‖v‖^2)
    (energy : ∑ k, ∑ o, ‖U k o-V o‖^2 ≤ 4*‖v‖^2)
    (st : ∀ k o, Stable (S k o))
    (ih : ∀ o, mean (PMF.uniformOfFintype K) (fun k => |S k o (V o)-R k o (V o)|) ≤ c*‖V o‖^2) :
    mean (PMF.uniformOfFintype K) (fun k => |(∑ o, S k o (U k o))-(∑ o, R k o (V o))|) ≤
      (4*Real.sqrt ((Fintype.card K:ℝ)⁻¹)+c)*‖v‖^2 := by
  let μ := PMF.uniformOfFintype K
  let d := fun k => ∑ o, ‖U k o-V o‖^2
  have nonneg (k : K) : 0≤d k := Finset.sum_nonneg fun _ _ => sq_nonneg _
  have atTag (k : K) : |(∑ o, S k o (U k o))-(∑ o, S k o (V o))| ≤ (2*‖v‖)*Real.sqrt (d k) := by
    rw [two_mul]
    apply QuantumDecapInstrument.Measured.transfer (U k) V _ _ _ _ _ (norm_nonneg _) (norm_nonneg _)
      (Real.sqrt_nonneg _) (nu k) nv _ (fun o => st k o _ _)
    rw [Real.sq_sqrt (nonneg k)]
  have mid : mean μ d ≤ ((Fintype.card K:ℝ)⁻¹)*(4*‖v‖^2) := by
    simp only [μ,mean,PMF.uniformOfFintype_apply,ENNReal.toReal_inv,ENNReal.toReal_natCast,←Finset.mul_sum]
    exact mul_le_mul_of_nonneg_left energy (by positivity)
  have m := (mean_sqrt μ d nonneg).trans (Real.sqrt_le_sqrt mid)
  have sq : Real.sqrt (4*‖v‖^2)=2*‖v‖ := by
    rw [show (4:ℝ)=2^2 by norm_num,←mul_pow,Real.sqrt_sq (by positivity)]
  rw [Real.sqrt_mul (by positivity : 0≤(Fintype.card K:ℝ)⁻¹),sq] at m
  have point (k : K) := (abs_sub_le (∑ o, S k o (U k o)) (∑ o, S k o (V o)) (∑ o, R k o (V o))).trans
    (add_le_add (atTag k) (QuantumDecapInstrument.Measured.diff_sum _ _))
  apply (mean_mono μ (fun k _ => point k)).trans
  rw [mean_add,mean_scale,mean_sum]
  exact (add_le_add (mul_le_mul_of_nonneg_left m (by positivity)) (Finset.sum_le_sum fun o _ => ih o)).trans_eq
    (by rw [←Finset.mul_sum,nv]; ring)

/-- A common instrument charges only the continuation error. -/
theorem common (V : O → E) (S R : K → O → ℝ) (c : ℝ) (v : E)
    (total : ∑ o, ‖V o‖^2=‖v‖^2)
    (ih : ∀ o, mean (PMF.uniformOfFintype K) (fun k => |S k o-R k o|) ≤ c*‖V o‖^2) :
    mean (PMF.uniformOfFintype K) (fun k => |(∑ o, S k o)-(∑ o, R k o)|) ≤ c*‖v‖^2 := by
  apply (mean_mono _ (fun k _ => QuantumDecapInstrument.Measured.diff_sum (S k) (R k))).trans
  rw [mean_sum]
  exact (Finset.sum_le_sum fun o _ => ih o).trans_eq (by rw [←Finset.mul_sum,total])

end
end Frodo.Security.QuantumMeasuredPerturbation

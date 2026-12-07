import SecurityProofs.Quantum.AdaptiveLooseAmplitude

/-! Remove a component of the incoming compressed state and carry its norm
through the adaptive postchallenge comparison. -/
namespace Frodo.Security.Figure5MeasuredCompiler
open QuantumPuncture QuantumAdaptiveLoose
open Frodo.KEM (Profile)
noncomputable section
variable {p : Profile} {I : Type} [Fintype I]

theorem carry_estimate (t : Tree p I) (k : Figure5QuantumMonitor.Secrets p) (q : ℕ)
    (v w : State I) (nw : ‖w‖≤‖v‖) (A B : State I → ℝ) (ha : Stable A) (hb : Stable B)
    (h : |A w-B w| ≤ 4*‖w‖*Real.sqrt ((q:ℝ)*hit t k w)) :
    |A v-B v| ≤ 4*(1+Real.sqrt (q:ℝ))*‖v‖*‖v-w‖ + 4*‖v‖*Real.sqrt ((q:ℝ)*hit t k v) := by
  have triangle : |A v-B v| ≤ |A v-A w|+|A w-B w|+|B v-B w| :=
    by
      have e := abs_sub_le (A v) (B w) (B v)
      rw [abs_sub_comm (B w) (B v)] at e
      linarith [abs_sub_le (A v) (A w) (B w)]
  have root := abs_le.mp (sqrt_hit_stable t k v w)
  have compare : Real.sqrt (hit t k w) ≤ Real.sqrt (hit t k v)+‖v-w‖ := by linarith [root.1]
  rw [Real.sqrt_mul (Nat.cast_nonneg q)] at h ⊢
  have h₁ : 4*‖w‖*(Real.sqrt (q:ℝ)*Real.sqrt (hit t k w)) ≤
      4*‖v‖*(Real.sqrt (q:ℝ)*(Real.sqrt (hit t k v)+‖v-w‖)) := by gcongr
  have h₂ : (‖v‖+‖w‖)*‖v-w‖≤(2*‖v‖)*‖v-w‖ := mul_le_mul_of_nonneg_right (by linarith) (norm_nonneg _)
  linarith [ha v w,hb v w,h.trans h₁]

end
end Frodo.Security.Figure5MeasuredCompiler

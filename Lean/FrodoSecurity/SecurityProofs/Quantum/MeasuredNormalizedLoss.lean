import SecurityProofs.Quantum.MeasuredRecordErasure

/-! The sum of the spreadness losses on both conditional IND branches fits
the single spreadness term in Eq. (5). Each branch may have one extra
honest challenge read. -/
namespace Frodo.Security.QuantumDecapInstrument.MeasNoRecord
open Frodo QuantumExtract Figure5Expansion QROM
open Frodo.KEM (Profile)
noncomputable section

theorem normalized_public_cost (b : Budget) (p : Profile) (g : ℕ) (ng : g ≤ b.totalQueries+1)
    (spread : b.gamma ≤ 8*p.seedSEBytes) :
    2*((b.qD:ℝ)*((g+b.qD:ℕ):ℝ)*sharpScale (seedMass p) + b.qD*(4*Real.sqrt (seedMass p)))
      ≤ simulationLoss b := by
  have he : seedMass p ≤ (2:ℝ)^(-(b.gamma:ℝ)) := by
    unfold seedMass
    rw [Real.rpow_neg (by norm_num : (0:ℝ)≤2),Real.rpow_natCast,one_div]
    exact inv_anti₀ (by positivity) (pow_le_pow_right₀ (by norm_num) spread)
  have hr : Real.sqrt 2 ≤ 3/2 := by nlinarith [Real.sq_sqrt (by norm_num : (0:ℝ)≤2)]
  have sharp : sharpScale (seedMass p) ≤ 6*Real.sqrt (seedMass p) := by
    apply mul_le_mul_of_nonneg_right _ (Real.sqrt_nonneg _)
    linarith only [hr]
  have s : Real.sqrt (seedMass p) ≤ (2:ℝ)^(-(b.gamma:ℝ)/2) := by
    apply (Real.sqrt_le_sqrt he).trans_eq
    rw [Real.sqrt_eq_rpow,←Real.rpow_mul (by norm_num : (0:ℝ)≤2)]
    congr 1; ring
  by_cases zero : b.qD=0
  · simp [zero,simulationLoss]
  have count : 12*(g+b.qD)+8 ≤ 12*(b.totalQueries+4*b.qD) := by omega
  have count' : 12*((g+b.qD:ℕ):ℝ)+8 ≤ 12*((b.totalQueries:ℝ)+4*b.qD) := by exact_mod_cast count
  unfold simulationLoss
  calc
    _ ≤ 2*((b.qD:ℝ)*(g+b.qD:ℕ)*(6*Real.sqrt (seedMass p)) + b.qD*(4*Real.sqrt (seedMass p))) := by gcongr
    _ = (b.qD:ℝ)*(12*((g+b.qD:ℕ):ℝ)+8)*Real.sqrt (seedMass p) := by ring
    _ ≤ (b.qD:ℝ)*(12*((b.totalQueries:ℝ)+4*b.qD))*(2:ℝ)^(-(b.gamma:ℝ)/2) := by gcongr
    _ = _ := by ring

end
end Frodo.Security.QuantumDecapInstrument.MeasNoRecord

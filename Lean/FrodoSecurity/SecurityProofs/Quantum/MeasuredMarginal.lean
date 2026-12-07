import SecurityProofs.Quantum.MeasNoRecord

/-! A private extraction has exactly zero observable effect at a visible leaf. -/
namespace Frodo.Security.QuantumDecapInstrument.MeasNoRecord
open Frodo Figure5Profile QuantumExtract QuantumPuncture Sequence Measured QROM
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option maxHeartbeats 200000
variable {X Z : Type} [LinearOrder X] [Fintype X] [Fintype Z] {p : Profile}

theorem projected_total (pr : Ietf.Primitives) (r : Request p X) (v : Ket X (G2Answer p) Z) :
    ∑ t, ‖projected pr r v t‖^2=‖v‖^2 := by
  have e := branch_total .real pr r v
  simpa only [Fintype.sum_prod_type,branch_sum_key] using e

theorem visible_mass (pr : Ietf.Primitives) (r : Request p X) (v : Ket X (G2Answer p) Z) (V : Finset Z) :
    (∑ t, acceptMass (V ×ˢ Finset.univ) (projected pr r v t)) = acceptMass (V ×ˢ Finset.univ) v := by
  simp only [acceptMass,Finset.sum_product]
  rw [Finset.sum_comm]
  apply Finset.sum_congr rfl; intro z _
  change (∑ t, ∑ db, ‖basisChange _ (recordBranch (fun _ : Z => targetFiber pr r) (compress v) t) db z‖^2)=_
  simp_rw [marginal]
  rw [Finset.sum_comm]
  have part (d : DB X (G2Answer p)) :
      (∑ t, ‖recordBranch (fun _ : Z => targetFiber pr r) (compress v) t d z‖^2)=‖compress v d z‖^2 := by
    simp [recordBranch,apply_ite]
  calc
    _ = ∑ d, ‖compress v d z‖^2 := Finset.sum_congr rfl fun d _ => part d
    _ = _ := marginal _ (amplitude v) z

end
end Frodo.Security.QuantumDecapInstrument.MeasNoRecord

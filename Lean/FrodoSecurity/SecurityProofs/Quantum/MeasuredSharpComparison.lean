import SecurityProofs.Quantum.MeasuredCCAComparison

/-! Normalized distinguishing gaps for two measured games, one for each
value of the hidden challenge bit. The spreadness term is charged once. -/
namespace Frodo.Security.QuantumDecapInstrument.MeasuredComparison
open Frodo Figure5Profile QuantumExtract QuantumPuncture Sequence Figure5Expansion
open Figure5ExpansionAtom ExtractableFrodoFailure Measured Figure5MixtureSecurity FirstFailure
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
variable {X Z : Type} [LinearOrder X] [Fintype X] [Fintype Z]

theorem sharp_normalized (b : QROM.Budget) (p : Profile) (base : Ietf.Primitives)
    (a : Ietf.Bytes 16) (sk : Seed p) (tree : Bool → Table p → Tree p X Z) (g : ℕ)
    (ng : g ≤ b.totalQueries+1) (keys : ∀ bit T, honestTree p base T a sk (tree bit T))
    (caps : ∀ bit T, within (tree bit T) g b.qD) (spread : b.gamma ≤ 8*p.seedSEBytes)
    (ψ : Bool → Table p → State Z) (unit : ∀ bit T, ‖ψ bit T‖=1)
    (vis : ∀ bit T, MeasNoRecord.visibleEnds (tree bit T)) :
    let r := fun bit => mean (tableLaw p) (fun T => MeasNoRecord.run (primitives p base T) true
      (tree bit T) (uniformTable (ψ bit T)))
    let s := fun bit => mean (tableLaw p) (fun T => Measured.run .sim (primitives p base T)
      (tree bit T) (uniformTable (ψ bit T)))
    |(r true-r false)-(s true-s false)| ≤ QROM.simulationLoss b +
      16*((g:ℝ)+b.qD)^2*(tableFailureMass p).toReal + 2*exceptionalBound p := by
  intro r s
  have h (bit : Bool) := sharp_branch_raw b p base a sk (tree bit) g ng (keys bit) (caps bit) spread
    (ψ bit) (unit bit) (vis bit)
  have point (bit : Bool) : |r bit-s bit| ≤ QROM.simulationLoss b/2+
      8*((g:ℝ)+b.qD)^2*(tableFailureMass p).toReal+exceptionalBound p := h bit
  rw [show r true-r false-(s true-s false)=(r true-s true)-(r false-s false) by ring]
  apply (abs_sub _ _).trans
  linarith only [point true,point false]

end
end Frodo.Security.QuantumDecapInstrument.MeasuredComparison

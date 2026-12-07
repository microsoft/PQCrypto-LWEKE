import SecurityProofs.Quantum.Figure5.MeasuredProbability
import SecurityProofs.Quantum.LeakyFailure
import SecurityProofs.Quantum.LeakArithmetic

/-! The normalized Eq. (5) comparison for an honest Figure 5 key, one
adaptively timed challenge, and repeated classical decapsulations. -/
namespace Frodo.Security.Figure5MeasuredCCA
open Frodo Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumDecapInstrument
open QuantumDecapInstrument.Sequence QuantumDecapInstrument.FirstFailure Figure5Expansion
open Figure5MixtureSecurity SHAKEMatrix Figure5ExpansionAtom ExtractableFrodoFailure
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub Figure5QuantumCPA.inputFinite
set_option maxHeartbeats 850000
set_option maxRecDepth 6500
set_option linter.unusedSectionVars false
variable {p : Profile} {Z : Type} [Fintype Z] [LinearOrder (Derive p)]

private theorem leaky_branch (base : Ietf.Primitives) (A : Strategy p Z) (b : QROM.Budget)
    (cap : boundedStrategy A b) (bit : Bool) (w : Z) (spread : b.gamma ≤ 8*p.seedSEBytes) :
    let N := (b.q:ℝ)+1+b.qD
    let C := 4*N^2*(1+b.qD*Real.sqrt (2*seedMass p))^2
    |sourceGame base A bit - simulatedGame base A bit w| ≤
      QROM.simulationLoss b/2 + C*(tableFailureMass p).toReal + exceptionalBound p := by
  intro N C
  rw [source_law]
  apply average_gap
  intro c
  apply average_gap
  intro g
  apply average_gap
  intro f
  let pr := primitives p base
  let u := fun T => setup (pr T) c g f
  let tree := fun T => treeFor (pr T) (u T) A bit w
  let ψ := fun T => fresh (p:=p) (A.initial (u T).pk)
  let a := (AlgebraicIetf.ops p base).matrixSeed c.2.1
  have hon (T) : honestTree p base T a c.1 (tree T) :=
    lower_honest base T a c.1 _ _ (setup_honest base T c g f) bit w (A.play (u T).pk) none
  have bound (T) : within (tree T) (b.q+1) b.qD :=
    lower_within _ _ bit w _ none b.q b.qF b.qD (cap (u T).pk)
  have unit (T) : ‖ψ T‖=1 := (fresh_norm _).trans (A.unit _)
  let stop := fun T => Measured.fail (pr T) (tree T) (uniformTable (ψ T))
  have frozen (T) : (if Bad p base T then 0 else stop T) ≤ C*rate p T c.1 := by
    by_cases h : Bad p base T
    · rw [if_pos h]
      exact mul_nonneg (by dsimp [C]; positivity) (rate_nonneg ..)
    · rw [if_neg h]
      simpa only [C,N,Nat.cast_add,Nat.cast_one] using
        FirstFailure.Leaky.frozen_unit p base T a c.1 h (tree T) (hon T) (b.q+1) b.qD (bound T) (ψ T) (unit T)
  have failure := mean_mono (tableLaw p) (fun T _ => frozen T)
  rw [mean_scale,mean_rate] at failure
  have e := MeasuredComparison.sharp_branch_of_good_failure b p base tree (b.q+1)
    (by unfold QROM.Budget.totalQueries; omega) bound spread ψ unit
    (fun T => lower_visible (pr T) (u T) bit w _ none) _ failure
  let R := fun T => MeasNoRecord.run (pr T) true (tree T) (uniformTable (ψ T))
  have re (T) : R T = ordinary (pr T) (u T) A bit :=
    uniform_lower (pr T) (u T) bit w (A.play (u T).pk) none (A.initial (u T).pk)
  change |mean (tableLaw p) R - _| ≤ _ at e
  simpa only [funext re] using! e

/-- The adversary retains its workspace across queries and the challenge.
The public-key simulator uses the same expansion table and an independent
fallback key. Both hidden-bit branches together pay Eq. (5) once. -/
theorem cca_eq5 (base : Ietf.Primitives) (A : Strategy p Z) (b : QROM.Budget)
    (cap : boundedStrategy A b) (w : Z) (spread : b.gamma ≤ 8*p.seedSEBytes)
    (delta : table4 p ≤ b.delta) :
    |sourceGame base A true-sourceGame base A false| ≤
      |simulatedGame base A true w-simulatedGame base A false w| +
        QROM.simulationLoss b + QROM.correctnessLoss b := by
  apply MeasuredComparison.normalized_leak_transfer b p (b.q+1)
    (by unfold QROM.Budget.totalQueries; omega) spread delta (sourceGame base A)
    (fun bit => simulatedGame base A bit w) (source_probability base A)
  intro bit
  simpa only [Nat.cast_add,Nat.cast_one] using leaky_branch base A b cap bit w spread

end
end Frodo.Security.Figure5MeasuredCCA

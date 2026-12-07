import SecurityProofs.Quantum.FirstFailureTree
import SecurityProofs.Quantum.ClassicalDecapCoupling
import SecurityProofs.Quantum.O2H

/-! The shared expansion table is sampled once. In the instrument with a
private measured extraction at every classical decapsulation, the probability
of the first wrong extracted plaintext contributes linearly through all
adaptive continuations. -/
namespace Frodo.Security.QuantumDecapInstrument.FirstFailure
open Frodo Figure5Profile QuantumExtract QuantumPuncture Sequence Figure5Expansion
open Figure5ExpansionAtom ExtractableFrodoFailure Measured Figure5MixtureSecurity
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option synthInstance.maxSize 2000
set_option maxHeartbeats 750000
variable {X Z : Type} [LinearOrder X] [Fintype X] [Fintype Z] {p : Profile}

theorem within_budget (t : Tree p X Z) (g d : ℕ) (cap : within t g d) : budget t d := by
  induction t generalizing g d with
  | done => trivial
  | gate _ _ ih => exact ih g d cap
  | read _ _ ih => exact ih (g-1) d cap.2
  | observe l t ih => exact fun o => ih o g d (cap o)
  | decap r t ih => exact ⟨cap.1,fun k => ih k g (d-1) (cap.2 k)⟩

theorem good_bounded (p : Profile) (base : Ietf.Primitives) (T : Table p) (good : ¬Bad p base T)
    (t : Tree p X Z) : bounded (primitives p base T) (seedMass p) t := by
  induction t with
  | done => trivial
  | gate _ _ ih | read _ _ ih => exact ih
  | observe _ _ ih => exact ih
  | decap r t ih => exact ⟨fun x => good_fiber p base T good _ _ _ _ _ x,ih⟩

open private Figure5Expansion.indicator_mean from SecurityProofs.Figure5.IdealExpansionCCA

theorem recorded_linear (p : Profile) (base : Ietf.Primitives) (a : Ietf.Bytes 16) (sk : Seed p)
    (tree : Table p → Tree p X Z) (g d : ℕ)
    (keys : ∀ T, honestTree p base T a sk (tree T)) (caps : ∀ T, within (tree T) g d)
    (ψ : Table p → State Z) (unit : ∀ T, ‖ψ T‖=1) :
    let acc := fun mode T => Measured.run mode (primitives p base T) (tree T) (uniformTable (ψ T))
    |mean (tableLaw p) (acc .real) - mean (tableLaw p) (acc .sim)| ≤
      d*(4*Real.sqrt (seedMass p)) + 8*((g:ℝ)+d)^2*(tableFailureMass p).toReal + exceptionalBound p := by
  intro acc
  let stop := fun T => fail (primitives p base T) (tree T) (uniformTable (ψ T))
  let h := (d:ℝ)*(4*Real.sqrt (seedMass p))
  have each (T : Table p) : |acc .real T - acc .sim T| ≤ (h+stop T) + if Bad p base T then 1 else 0 := by
    by_cases bad : Bad p base T
    · rw [if_pos bad]
      have bound (m : Mode) := run_bounds m (primitives p base T) (tree T) (uniformTable (ψ T))
      simp only [uniform_norm,unit,one_pow] at bound
      have hn : 0 ≤ h := by dsimp [h]; positivity
      have sn := fail_nonneg (primitives p base T) (tree T) (uniformTable (ψ T))
      change 0 ≤ stop T at sn
      change ∀ m, 0 ≤ acc m T ∧ acc m T ≤ 1 at bound
      exact abs_le.mpr ⟨by linarith [(bound .real).1,(bound .sim).2],by linarith [(bound .real).2,(bound .sim).1]⟩
    · rw [if_neg bad,add_zero]
      have e := comparison (primitives p base T) (seedMass p) (by unfold seedMass; positivity)
        (tree T) d (within_budget _ g d (caps T)) (good_bounded p base T bad _) (uniformTable (ψ T))
      simpa only [uniform_norm,unit,one_pow,mul_one] using e
  apply (QuantumPuncture.mean_abs_diff (tableLaw p) _ _).trans
  apply (mean_mono (tableLaw p) (fun T _ => each T)).trans
  rw [mean_add,mean_add,const_mean,Figure5Expansion.indicator_mean]
  exact add_le_add (add_le_add_right (average p base a sk tree g d keys caps ψ unit) h) (bad_bound p base)

end
end Frodo.Security.QuantumDecapInstrument.FirstFailure

import SecurityProofs.AppendixC.NoiseFullProduct
import SecurityProofs.AppendixC.NoiseFullLaw
import SecurityProofs.AppendixC.NoiseOWProfile

/-! Opening the complete dependent Frodo seed table is distributionally
equivalent to sampling just the expansion rows actually requested. -/
namespace Frodo.Security.NoiseFull
open OracleComp OracleSpec AdaptiveNoise NoiseFullLaw
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {D X R : Type} (Seed Slot : D → Type)
  [Fintype (Addr Seed)] [DecidableEq (Addr Seed)] [∀ d, Fintype (Slot d)]

/-- Whole-output law for any dependent finite address family. A fresh oracle
row contains exactly one independent coefficient for every slot in its
own domain. The law of those coefficients may have infinite support. -/
theorem adaptive_full (μ : PMF X) (p : Program Seed Slot X R) :
    (full Seed Slot μ).bind (fun T => fixedTree Seed Slot T p) = runTree Seed Slot μ p ∅ := by
  have h := tree_law Seed Slot μ (full Seed Slot μ) (fun a k => full_swap Seed Slot μ a k) p ∅
  exact h

/-- Probability distribution on the exact two-domain expansion-table type
used by the Figure 6 and cross-user search programs. -/
def profileLaw (p : Profile) (μ : PMF ℤ) : PMF (NoiseTape.Tables p) :=
  (full (profileSeed p) (slots p.n) μ).map (fun T d s => T ⟨d,s⟩)

theorem profile_game (p : Profile) (μ : PMF ℤ) (q : OracleComp (profileOracle p) R) :
    (profileLaw p μ).bind (fun T => (evalDist (NoiseTape.fixed T q)).run) =
      game (profileSeed p) (slots p.n) μ q := by
  unfold profileLaw
  rw [PMF.bind_map]
  calc
    _ = (full (profileSeed p) (slots p.n) μ).bind (fun T => fixedTree (profileSeed p) (slots p.n) T q.run) := by
      apply congrArg (full (profileSeed p) (slots p.n) μ).bind; funext T
      exact profile_eval p T q
    _ = _ := adaptive_full _ _ μ q.run

/-- The expected conditional OW success over the complete secret table equals
the success of the adaptive noise program. The sum includes every possible
table and permits the rounded Gaussian's infinite coefficient support. -/
theorem profile_win (p : Profile) (μ : PMF ℤ) (q : OracleComp (profileOracle p) Bool) :
    (∑' T : NoiseTape.Tables p, ((profileLaw p μ) T).toReal * (probOutput (NoiseTape.fixed T q) true).toReal) =
      ((game (profileSeed p) (slots p.n) μ q) (some true)).toReal := by
  rw [← profile_game,PMF.bind_apply,ENNReal.tsum_toReal_eq (fun T =>
    ENNReal.mul_ne_top ((profileLaw p μ).apply_ne_top _) ((evalDist (NoiseTape.fixed T q)).run.apply_ne_top _))]
  simp only [ENNReal.toReal_mul]
  rfl

end
end Frodo.Security.NoiseFull

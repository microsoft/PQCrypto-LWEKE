import SecurityProofs.Quantum.RewindParallel
import SecurityProofs.Quantum.LimitedQuery

/-! Replacing the public simulator's H table by limited independence.
Only the averaged readout needs to agree, separately for each setup,
challenge ciphertext vector and candidate plaintext tape. -/
namespace Frodo.Security.QuantumPuncture.Rewind.Degree
open Serial Public Figure5MixtureSecurity Frodo SHAKEMatrix
open QuantumLimitedTables (Local SameMarginals same_score)
open private Figure5QuantumCPA.atom_bind Figure5QuantumCPA.mean_bind
  Figure5QuantumCPA.mean_pure from SecurityProofs.Quantum.Figure5.QuantumRecovery
open private SHAKEMatrix.flat_pair from SecurityProofs.Shared.SHAKEMatrix
open private QuantumLimitedTables.uniform_restrict from SecurityProofs.Quantum.LimitedQuery
open scoped Classical
noncomputable section
set_option maxHeartbeats 400000
set_option maxRecDepth 4000
set_option synthInstance.maxSize 2000
set_option pp.maxSteps 300
set_option linter.unusedSectionVars false

variable {I J PK M S R C K : Type} [Fintype I] [Fintype J] [Fintype PK]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [Fintype R] [Nonempty R]
  [Fintype C] [Fintype K] [Nonempty K]

section
local instance (priority := 2000) addressEq {PK M C S : Type} :
    DecidableEq (Patch.Address PK M C S) := Classical.typeDecidableEq _

/-- Keep the independent slot keys uniform when changing the table law. -/
def seeded (μ : PMF (Table PK M C S K)) : PMF (Coins J PK M C S K) :=
  μ.bind fun f => (flat (J → K)).map (Prod.mk f)

private theorem seeded_mean (μ : PMF (Table PK M C S K)) (g : Coins J PK M C S K → ℝ) :
    mean (seeded μ) g = mean (flat (J → K)) fun k => mean μ fun f => g (f,k) := by
  change mean (μ.bind fun f => (flat (J → K)).bind fun k => PMF.pure (f,k)) g = _
  rw [PMF.bind_comm μ (flat (J → K))]
  simp only [Figure5QuantumCPA.mean_bind, Figure5QuantumCPA.mean_pure]

/-- Equality for the fair-bit CPA adversary in either mode. The score's
locality is required uniformly in the public inputs and independent keys. -/
theorem advantage_eq (keys : PMF (J → PK)) (enc : Encrypt PK M R C)
    (P : Simulation I J PK M S C (Coins J PK M C S K)) (mode : Mode)
    (μ : PMF (Table PK M C S K)) (n : ℕ)
    (same : SameMarginals (flat _) μ n)
    (localScore : ∀ pk s k ct m, Local (Patch.Address PK M C S) K n
      (fun f => (mode.score (find ((P pk s (f,k) ct).steps m) (P pk s (f,k) ct).input) : ℂ))) :
    advantage keys enc (adversary P (flat (Coins J PK M C S K)) mode) =
      advantage keys enc (adversary P (seeded μ) mode) := by
  have uniform : flat (Coins J PK M C S K) =
      seeded (flat (Table PK M C S K)) := (SHAKEMatrix.flat_pair ..).symm
  have score (pk : J → PK) (s : J → S) (ct : J → C) (m : J → M) :
      mean (flat (Coins J PK M C S K)) (fun w =>
        ((if eligible pk s m then readout (P pk s w ct) m mode else PMF.pure false) true).toReal) =
      mean (seeded μ) (fun w =>
        ((if eligible pk s m then readout (P pk s w ct) m mode else PMF.pure false) true).toReal) := by
    rw [uniform, seeded_mean, seeded_mean]
    apply congrArg (mean _)
    funext k
    by_cases good : eligible pk s m
    · simp only [good, ite_true]
      change mean (flat _) (fun f => Hybrid.win (readout (P pk s (f,k) ct) m mode)) =
        mean μ (fun f => Hybrid.win (readout (P pk s (f,k) ct) m mode))
      simp only [readout_probability]
      exact same_score _ _ _ same _ (localScore pk s k ct m)
    · simp only [ite_eq_right good, const_mean]
  have bit (b : Bool) :
      Hybrid.win (branch keys enc (adversary P (flat (Coins J PK M C S K)) mode) b) =
      Hybrid.win (branch keys enc (adversary P (seeded μ) mode) b) := by
    simp only [Hybrid.win, branch, adversary, Figure5QuantumCPA.atom_bind]
    apply congrArg (mean _)
    funext pk
    apply congrArg (mean _)
    funext t
    apply congrArg (mean _)
    funext r
    apply congrArg (mean _)
    funext s
    exact score t.2.2.1 s _ t.2.2.2
  rw [fair_gap, fair_gap, bit true, bit false]

end
variable {X 𝔽 : Type} [Fintype X] [Field 𝔽] [Fintype 𝔽]

/-- The table is the evaluation function of n independent field
coefficients. Only the coefficients need to be sampled. -/
def polynomial (code : X ↪ 𝔽) (decode : 𝔽 → K) (n : ℕ) : PMF (X → K) :=
  (flat (Fin n → 𝔽)).map fun c x => decode (QuantumLimitedTables.read code c x)

theorem polynomial_marginals (code : X ↪ 𝔽) (decode : 𝔽 → K)
    (balanced : (flat 𝔽).map decode = flat K) (n : ℕ) :
    SameMarginals (flat (X → K)) (polynomial code decode n) n := by
  intro s small
  rw [polynomial, PMF.map_comp, QuantumLimitedTables.uniform_restrict]
  exact (QuantumLimitedTables.uniform_project code decode balanced n s small).symm

end
end Frodo.Security.QuantumPuncture.Rewind.Degree

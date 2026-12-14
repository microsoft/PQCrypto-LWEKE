import SecurityProofs.GHSFrodo.Main
import SecurityProofs.GHSFrodo.ProfileFailure

/-! # GHS25 on the three FrodoPKE parameter sets

These endpoints use the numerical decryption certificates, word
sampler, symbol encoder, and symbol decoder. Both use independent
uniform public matrices. The seeded theorem uses a single ideal table
and a one-pass query hypothesis inside SeededBound.
-/
namespace Frodo.Security.GHSFrodo
open Frodo.Algebraic PKE HonestBytes
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option maxHeartbeats 400000
set_option maxRecDepth 5000
set_option synthInstance.maxSize 9000
set_option linter.unusedSectionVars false
set_option pp.maxSteps 400

variable {u c : ℕ} [NeZero u] [NeZero c] {I R S K Z : Type}
  [Fintype I] [Nonempty I] [Fintype R] [Nonempty R]
  [Fintype S] [Nonempty S] [Fintype K] [Nonempty K] [Fintype Z] [Nonempty Z]

theorem budget_dilation (b : ℕ) (mode : QuantumPuncture.Rewind.Public.Mode) :
    Reprogram.budget 0 b mode = b^2 * dilation mode := by
  cases mode <;> simp [Reprogram.budget, Reprogram.moment, dilation]

private theorem plenty (n : ℕ) : 4 ≤ Fintype.card (Coins (Fin 65536) n) := by
  let f : Fin 4 → Coins (Fin 65536) n :=
    fun i _ => (fun _ => 0, fun _ => 0, fun _ => i.castLE (by decide))
  have inj : Function.Injective f := by
    intro i j h
    exact Fin.ext (congrArg (fun r => ((r 0).2.2 0).val) h)
  exact (Fintype.card_fin 4).ge.trans (Fintype.card_le_of_injective f inj)

/-- Fresh full-length encryption tapes. The only quantitative hypotheses
are the adversary budget and the number of available message/salt pairs. -/
theorem frodo_fresh (p : Profile) [LinearOrder (Design (matrixWidth p) p.n × Symbols p × S)]
    (A : GHS5.Adversary u c (Design (matrixWidth p) p.n) (Symbols p)
      (Coins (Fin 65536) p.n) (Body (matrixWidth p) p.n) S K Z)
    (g h D : ℕ) (cap : A.Bounded g h D)
    (fit : u*c ≤ Fintype.card (Symbols p) * Fintype.card S) :
    FreshBound (wordSample p) (symbolEncode p) (symbolDecode p) A g h D
      (WorstMessage.tableBound p) (((2:ℝ)^profileBits p)⁻¹) := by
  have small : profileCap p ≤ 1 := by
    unfold profileCap
    exact inv_le_one_of_one_le₀ (one_le_pow₀ (by norm_num))
  rw [← profileCap_pow]
  exact fresh_bound _ _ _ A g h D cap fit (plenty _) _ (wordSample_cap p) small _
    (profile_failure p)

/-- One shared expansion table for all honest and adversarial accesses.
I and R may have equal cardinalities. Their tags are still disjoint. -/
theorem frodo_seeded (p : Profile) [LinearOrder (Design (matrixWidth p) p.n × Symbols p × S)]
    (A : Table (Fin 65536) I R p.n → GHS5.Adversary u c (Design (matrixWidth p) p.n)
      (Symbols p) R (Body (matrixWidth p) p.n) S K Z)
    (g h D : ℕ) (cap : ∀ T, (A T).Bounded g h D)
    (fit : u*c ≤ Fintype.card (Symbols p) * Fintype.card S) (large : 4 ≤ Fintype.card R) :
    SeededBound (wordSample p) (symbolEncode p) (symbolDecode p) A g h D
      (WorstMessage.tableBound p) (((2:ℝ)^profileBits p)⁻¹) := by
  rw [← profileCap_pow]
  exact seeded_bound _ _ _ A g h D cap fit large _ (wordSample_cap p) _ (profile_failure p)

end
end Frodo.Security.GHSFrodo

import SecurityProofs.Quantum.LeakyTree
import SecurityProofs.Quantum.LeakyKeys
import SecurityProofs.Quantum.PhysicalLaw

/-! Quantitative first-failure bound for an actual measured Frodo simulation
on a good frozen expansion table. The ordinary table starts fully populated.
Every intervening measurement and read uses the same oracle. -/
namespace Frodo.Security.QuantumDecapInstrument.FirstFailure.Leaky
open Frodo Figure5Profile QuantumExtract QuantumPuncture Sequence Sequence.Growth
open Figure5Expansion Figure5ExpansionAtom ExtractableFrodoFailure Measured
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
variable {X Z : Type} [LinearOrder X] [Fintype X] [Fintype Z]
set_option linter.unusedSectionVars false
set_option synthInstance.maxSize 2000
set_option maxHeartbeats 700000

theorem physical_laws (p : Profile) (base : Ietf.Primitives) (T : Table p) (seed : Ietf.Bytes 16) (sk : Seed p) :
    Laws (primitives p base T) (marks (X:=X) p base T seed sk) (PhysicalLaw.L (Z:=Z))
      (2*Real.sqrt (rate p T sk)) (Real.sqrt (2*seedMass p)) (seedMass p) := by
  let B := marks (X:=X) p base T seed sk
  have rates (x : X) : (B x).card/(Fintype.card (G2Answer p):ℝ) ≤ rate p T sk :=
    (address_rate p base T seed sk (fun _ : X => Vector.replicate p.secBytes 0) x).le
  refine ⟨PhysicalLaw.nonneg,PhysicalLaw.gate,PhysicalLaw.read,PhysicalLaw.observe,
    fun r v t => (PhysicalLaw.keys .sim _ r v t).le,fun r v cap => PhysicalLaw.projected _ r _ cap v,?_,?_⟩
  · intro P v
    exact (Leaky.read P B _ rates v).trans_eq (by rw [add_comm ‖v‖]; rfl)
  · intro r v t
    exact (Leaky.keys _ r B _ rates v t).trans_eq (by rw [add_comm ‖Measured.projected _ r v t‖]; rfl)

theorem frozen_unit (p : Profile) (base : Ietf.Primitives) (T : Table p) (seed : Ietf.Bytes 16) (sk : Seed p)
    (good : ¬Bad p base T) (tree : Tree p X Z) (hon : honestTree p base T seed sk tree)
    (g d : ℕ) (cap : within tree g d) (ψ : State Z) (unit : ‖ψ‖=1) :
    fail (primitives p base T) tree (uniformTable ψ) ≤
      4*((g:ℝ)+d)^2*(1+d*Real.sqrt (2*seedMass p))^2*rate p T sk := by
  have bound := tree_bound p base T seed sk PhysicalLaw.L _ _ _ (by positivity) (Real.sqrt_nonneg _)
    (physical_laws p base T seed sk) tree hon (good_bounded p base T good tree) g d cap (uniformTable ψ)
  dsimp only at bound
  rw [stateMark,uniform_clean,PhysicalLaw.initial,uniform_norm,unit,mul_zero,zero_add,mul_one] at bound
  have sq := pow_le_pow_left₀ (Real.sqrt_nonneg _) bound 2
  rw [Real.sq_sqrt (fail_nonneg ..)] at sq
  apply sq.trans_eq
  simp only [zero_add,mul_pow,Real.sq_sqrt (rate_nonneg p T sk)]
  ring

end
end Frodo.Security.QuantumDecapInstrument.FirstFailure.Leaky

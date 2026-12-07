import SecurityProofs.AppendixC.NoiseOWProfile
import SecurityProofs.AppendixC.NoiseOWGaussian
import SecurityProofs.AppendixC.NoiseOWPair
import SecurityProofs.Shared.NoiseTapeROM

/-! Table 3 noise substitution in the shared-cache random-expansion model.
The selector-free two-key solver has no participant-supplied budget premise.
All noises are indexed by their original seeds. The public matrix generator
and the IETF encoding rules stay fixed when the noise law changes. -/
namespace Frodo.Security.NoiseOWResult
open Frodo.KEM (Profile)
open OracleComp USimulation AdaptiveNoise NoiseOWGaussian
open scoped Classical ENNReal
noncomputable section

def target (p : Profile) := law (scale p)
def loss (p : Profile) := Renyi.fullDivergence (mass (signedLaw p)) (mass (target p)) (order p)

private theorem support (p : Profile) (x : ℤ) (zero : mass (target p) x = 0) : mass (signedLaw p) x = 0 :=
  False.elim ((mass_pos _ (scale_pos p) x).ne' zero)

/-- All profiles, including the independent public G table and any adaptive
Figure 6 program bounded on direct table reads and plaintext checks. -/
theorem figure6_table3 (p : Profile) (h : Frodo.Ietf.Primitives) (u cap qK qE qP : ℕ)
    (A : (Fin u → NoiseOWProfile.PK p) → OracleComp (NoiseTape.Calls p u (NoiseOWProfile.Msg p)
      (NoiseOWProfile.Salt p) (NoiseOWProfile.CT p)) (Fin u × NoiseOWProfile.Msg p))
    (hk : ∀ pk, Within NoiseTape.publicKeyCost (A pk) qK)
    (he : ∀ pk, Within NoiseTape.publicEncCost (A pk) qE)
    (hp : ∀ pk, Within NoiseTape.checkCost (A pk) qP) :
    let prog := NoiseTape.rom (NoiseOWProfile.model p h) u cap A
    ((byteTree p prog.run ∅) (some true)).toReal ≤
      (((game (profileSeed p) (slots p.n) (target p) prog) (some true)).toReal *
        Real.exp ((NoiseTape.sampleCount p u cap qK qE qP : ℝ) * loss p)) ^ (1-1/(order p)) :=
  NoiseTape.rom_experiment_substitution _ u cap qK qE qP A hk he hp (target p) (order p)
    (order_gt_one p) (support p) (moment_summable p _ _ (order_gt_one p))

/-- For the explicit cross-user solver there are two calls to key generation
and two to encryption. Coin draws, public G and reusing a seed entail no
additional independent coefficients. The resulting count is 64n+128. -/
theorem pair_table3 (p : Profile) (h : Frodo.Ietf.Primitives) :
    let prog := NoiseOWPair.whole (S:=NoiseOWProfile.Salt p) (NoiseOWProfile.model p h)
    ((byteTree p prog.run ∅) (some true)).toReal ≤
      (((game (profileSeed p) (slots p.n) (target p) prog) (some true)).toReal *
        Real.exp (((64*p.n+128:ℕ):ℝ) * loss p)) ^ (1-1/(order p)) := by
  let prog := NoiseOWPair.whole (S:=NoiseOWProfile.Salt p) (NoiseOWProfile.model p h)
  have caps := NoiseTape.caps_of_within p prog 2 2
    (by simpa only [Nat.mul_one,Nat.mul_zero,Nat.add_zero] using
      NoiseOWPair.whole_budget (S:=NoiseOWProfile.Salt p) (NoiseOWProfile.model p h) 1 0)
    (by simpa only [Nat.mul_one,Nat.mul_zero,Nat.zero_add] using
      NoiseOWPair.whole_budget (S:=NoiseOWProfile.Salt p) (NoiseOWProfile.model p h) 0 1)
  have hbound := frodo_ideal_bytes_substitution p prog (target p) 2 2 caps (order p)
    (order_gt_one p) (support p) (moment_summable p _ _ (order_gt_one p))
  simpa only [show 2*(16*p.n)+2*(16*p.n+64) = 64*p.n+128 by ring,loss] using hbound

end
end Frodo.Security.NoiseOWResult

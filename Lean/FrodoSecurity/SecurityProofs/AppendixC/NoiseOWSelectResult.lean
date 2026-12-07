import SecurityProofs.AppendixC.NoiseOWResult
import SecurityProofs.AppendixC.NoiseOWSelectLaw
import SecurityProofs.Shared.NoiseTapeSelectCount

/-! Table 3 distribution switch for the checking-based multi-user selector.
The expansion budget includes all simulated user keys, the external target,
honest encryptions, local re-encryptions, and public seed-expansion calls. -/
namespace Frodo.Security.NoiseOWResult
open OracleComp USimulation AdaptiveNoise NoiseOWGaussian NoiseTapeSelect
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section

local instance byteSampler (n : ℕ) : SelectableType (Frodo.Ietf.Bytes n) :=
  STChallenge.finiteSampler _

private abbrev ProfileOracles (p : Profile) := STU.Oracles (NoiseOWProfile.Msg p) (NoiseOWProfile.Salt p)
  (NoiseOWProfile.CT p) (NoiseOWProfile.Seed p) (NoiseOWProfile.Msg p)
local instance profileSampler (p : Profile) (j : Unit ⊕ Unit) : SelectableType ((ProfileOracles p).range j) := by
  rcases j with ⟨⟩|⟨⟩
  · exact byteSampler p.seedSEBytes
  · exact byteSampler p.secBytes

/-- All twelve concrete profiles use the order and standard deviation in the
corresponding Table 3 row. Each run uses one shared expansion cache. -/
theorem selector_table3 {u : ℕ} [NeZero u] (p : Profile) (h : Frodo.Ietf.Primitives)
    [SelectableType (NoiseOWProfile.Msg p)] (cap : ℕ) (dummy : NoiseOWProfile.Msg p)
    (A : (Fin u → NoiseOWProfile.PK p) → OracleComp (Src p u (NoiseOWProfile.Msg p)
      (NoiseOWProfile.Salt p) (NoiseOWProfile.CT p) (NoiseOWProfile.Msg p)) Bool)
    (qK qE qF qD : ℕ)
    (hk : ∀ pk, Within keyCost (A pk) qK) (he : ∀ pk, Within encCost (A pk) qE)
    (hf : ∀ pk, Within fCost (A pk) qF) (hd : ∀ pk, Within dCost (A pk) qD) :
    let P := NoiseOWProfile.model p h
    let prog := NoiseTape.rom P 1 cap (solver P cap dummy A)
    ((byteTree p prog.run ∅) (some true)).toReal ≤
      (((game (profileSeed p) (slots p.n) (target p) prog) (some true)).toReal *
        Real.exp ((count p u cap qK qE qF qD : ℝ)*loss p)) ^ (1-1/(order p)) :=
  selector_substitution _ cap dummy A qK qE qF qD hk he hf hd (target p) _ (order_gt_one p)
    (fun x hx => False.elim ((mass_pos _ (scale_pos p) x).ne' hx)) (moment_summable p _ _ (order_gt_one p))

/-- Restore the IETF FIPS noise-expansion function for all calls. The
resulting success probability equals Figure 6 with the cached selector. -/
theorem selector_fixed_fips {u : ℕ} [NeZero u] (p : Profile) (cap : ℕ) (dummy : NoiseOWProfile.Msg p)
    (A : (Fin u → NoiseOWProfile.PK p) → OracleComp (Src p u (NoiseOWProfile.Msg p)
      (NoiseOWProfile.Salt p) (NoiseOWProfile.CT p) (NoiseOWProfile.Msg p)) Bool) :
    let P := NoiseOWProfile.model p Frodo.Ietf.fipsPrimitives
    let T := NoiseOWProfile.table p Frodo.Ietf.fipsPrimitives
    let B := USelectLazy.solver (NoiseTape.base P T) cap dummy (fun pk => NoiseOWSelectLaw.freezeSource T (A pk))
    Games.searchAdvantage (NoiseTape.fixed T (NoiseTape.rom P 1 cap (solver P cap dummy A))) =
      Games.searchAdvantage (Games.runROM (Games.owPCA (STU.st (M:=NoiseOWProfile.Msg p) (Salt:=NoiseOWProfile.Salt p)
        (K:=NoiseOWProfile.Msg p) (NoiseTape.base P T)) 1 cap (fun pub => STSecret.withG (B pub)))) :=
  NoiseOWSelectLaw.figure6 _ _ cap dummy A

/-- The corresponding fixed-FIPS identity for the two-key solver. Its
random-expansion risk is compared separately by pair_table3. -/
theorem pair_fixed_fips (p : Profile) :
    let P := NoiseOWProfile.model p Frodo.Ietf.fipsPrimitives
    let T := NoiseOWProfile.table p Frodo.Ietf.fipsPrimitives
    Games.searchAdvantage (NoiseTape.fixed T (NoiseOWPair.whole (S:=NoiseOWProfile.Salt p) P)) =
      Games.searchAdvantage (Games.runROM (Games.owPCA (STU.st (K:=NoiseOWProfile.Msg p) (NoiseTape.base P T)) 1 1
        (fun pub => STSecret.withG (UKeySeparation.pairSolver (S:=NoiseOWProfile.Salt p) (NoiseTape.base P T) pub)))) :=
  NoiseOWPair.figure6 _ _

end
end Frodo.Security.NoiseOWResult

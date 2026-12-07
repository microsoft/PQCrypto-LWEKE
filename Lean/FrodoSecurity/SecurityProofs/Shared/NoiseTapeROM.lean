import SecurityProofs.Shared.NoiseTapeLaw
import SecurityProofs.Shared.NoiseTapeSubstitution
import SecurityProofs.AppendixC.UCCAAverage

/-! Independently sampling the complete public G table inside Figure 6
preserves both the ideal-noise coefficient count and the conditional
acceptance kernel used in the Rényi comparison. -/
namespace Frodo.Security.NoiseTape
open Games OracleComp USimulation AdaptiveNoise
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {p : Profile} {Z PK SK C M S K : Type} [DecidableEq C] [DecidableEq M] [DecidableEq S]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [Fintype (Seed p)] [Nonempty (Seed p)]

def rom (P : Model p Z PK SK C M) (u cap : ℕ)
    (A : (Fin u → PK) → OracleComp (Calls p u M S C) (Fin u × M)) :
    OracleComp (profileOracle p) Bool := do
  let G ← draw (Games.uniform (M × S → Seed p))
  experiment P G u cap A

theorem rom_caps (P : Model p Z PK SK C M) (u cap qK qE qP : ℕ)
    (A : (Fin u → PK) → OracleComp (Calls p u M S C) (Fin u × M))
    (hk : ∀ pk, Within publicKeyCost (A pk) qK) (he : ∀ pk, Within publicEncCost (A pk) qE)
    (hp : ∀ pk, Within checkCost (A pk) qP) :
    FreshCaps (profileSeed p) (slots p.n) (rom P u cap A).run ∅ (frodoCaps (u+qK) (u*cap+qE+qP)) := by
  have free {β : Type} (d : ProbComp β) (k : β → OracleComp (profileOracle p) Bool)
      (b : Domain → ℕ) (cap : ∀ x, FreshCaps (profileSeed p) (slots p.n) (k x).run ∅ b) :
      FreshCaps (profileSeed p) (slots p.n) ((draw d >>= k).run) ∅ b := by
    induction d using OracleComp.inductionOn with
    | pure x => exact cap x
    | failure => trivial
    | query_bind n x l ih =>
      change FreshCaps _ _ ((OracleComp.lift (OracleSpec.query (spec:=profileOracle p) (.inr n) x) >>=
        fun v => draw (l v)) >>= k).run ∅ b
      rw [bind_assoc]
      exact ih
  exact free (Games.uniform (M × S → Seed p)) _ _ (fun g => experiment_caps P g u cap qK qE qP A hk he hp)

theorem rom_experiment_tape (P : Model p Z PK SK C M) (u cap qK qE qP : ℕ)
    (A : (Fin u → PK) → OracleComp (Calls p u M S C) (Fin u × M))
    (hk : ∀ pk, Within publicKeyCost (A pk) qK) (he : ∀ pk, Within publicEncCost (A pk) qE)
    (hp : ∀ pk, Within checkCost (A pk) qP) (μ : PMF ℤ) :
    let prog := rom P u cap A
    let n := sampleCount p u cap qK qE qP
    game (profileSeed p) (slots p.n) μ prog =
      (Hybrid.inds n (fun _ => μ)).bind (replay none (expand _ _ prog.run ∅) n) := by
  dsimp only
  apply game_eq_eager
  simpa only [frodo_width_budget, sampleCount] using
    budget_of_caps _ _ _ _ _ (rom_caps P u cap qK qE qP A hk he hp)

theorem rom_experiment_substitution (P : Model p Z PK SK C M) (u cap qK qE qP : ℕ)
    (A : (Fin u → PK) → OracleComp (Calls p u M S C) (Fin u × M))
    (hk : ∀ pk, Within publicKeyCost (A pk) qK) (he : ∀ pk, Within publicEncCost (A pk) qE)
    (hp : ∀ pk, Within checkCost (A pk) qP) (Q : PMF ℤ) (a : ℝ) (ha : 1<a)
    (ac : ∀ x, mass Q x = 0 → mass (signedLaw p) x = 0)
    (moment : Summable (fun x => mass Q x * (mass (signedLaw p) x / mass Q x)^a)) :
    let prog := rom P u cap A
    ((byteTree p prog.run ∅) (some true)).toReal ≤
      (((game (profileSeed p) (slots p.n) Q prog) (some true)).toReal *
        Real.exp ((sampleCount p u cap qK qE qP : ℝ)*Renyi.fullDivergence (mass (signedLaw p)) (mass Q) a)) ^
        (1-1/a) :=
  frodo_ideal_bytes_substitution p _ Q _ _ (rom_caps P u cap qK qE qP A hk he hp) a ha ac moment

/-- With a fixed seed-expansion function, closing G agrees with the actual
lazy random-oracle Figure 6 advantage for the salted transform. -/
theorem rom_figure6 [Fintype C] [Fintype K] [Nonempty K] [DecidableEq (Seed p)]
    [SelectableType (Seed p)] [SelectableType K]
    [∀ i, SelectableType ((STU.Oracles M S C (Seed p) K).range i)]
    (T : Tables p) (P : Model p Z PK SK C M) (u cap : ℕ)
    (A : (Fin u → PK) → OracleComp (Calls p u M S C) (Fin u × M)) :
    searchAdvantage (fixed T (rom P u cap A)) =
      searchAdvantage (runROM (owPCA (STU.st (K:=K) (base P T)) u cap
        (fun pk => STSecret.withG (freeze T (A pk))))) := by
  rw [STSecret.game_secret]
  unfold searchAdvantage rom
  rw [fixed_bind,fixed_draw,UCCAAverage.uniform_mass]
  simp_rw [fixed_experiment]
  exact (MixedROM.runROM_as_mean (STSecret.game (base P T) true u cap (fun pk => freeze T (A pk))) true).symm

end
end Frodo.Security.NoiseTape

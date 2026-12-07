import SecurityProofs.AppendixC.ClassicalINDSource
import SecurityProofs.AppendixC.NoiseINDReady

/-! Four base IND participants for the classical KEM reduction. Each
participant is generated from the original CCA program before any noise
table is sampled. Its tagged expansion reads share the challenger's cache. -/
namespace Frodo.Security.ClassicalOperationalIND
open OracleComp Games USimulation NoiseMixture NoiseComposition NoiseSignedAverage ClassicalSignedNoise
open Lemma4Reduction UKeySeparation
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section

open ClassicalNoise
local instance bytesSampler (n : ℕ) : SelectableType (Frodo.Ietf.Bytes n) := STChallenge.finiteSampler _
local instance rangeSampler (p : Profile) (j : Unit ⊕ Unit) :
    SelectableType ((STU.Oracles (NoiseOWProfile.Msg p) (NoiseOWProfile.Salt p) (NoiseOWProfile.CT p)
      (NoiseOWProfile.Seed p) (NoiseOWProfile.Msg p)).range j) := by
  rcases j with ⟨⟩ | ⟨⟩ <;> exact bytesSampler _

open NoiseOWProfile (PK SK Msg Salt CT)

abbrev SourceOW (p : Profile) :=
  (Fin 1 → PK p) → OracleComp (NoiseTape.Calls p 1 (Msg p) (Salt p) (CT p)) (Fin 1 × Msg p)

abbrev BaseIND (p : Profile) := (Fin 1 → PK p) → OracleComp (NoiseINDGame.Calls p 1 (Msg p) (CT p)) Bool

/-- Standard normalized LR advantage with an additional common expansion
oracle. The participant takes only the public keys as explicit input. -/
def advantage (p : Profile) (h : Frodo.Ietf.Primitives) (c : ℕ) (B : BaseIND p) :=
  2 * |((AdaptiveNoise.game (AdaptiveNoise.profileSeed p) (AdaptiveNoise.slots p.n)
    (NoiseOWResult.target p) (NoiseINDGame.experiment (NoiseOWProfile.model p h) c B)) (some true)).toReal - 1/2|

/-- The recovery and overlap tests both receive the same tagged oracle
interface as the honest LR encryptor. -/
def operationalBound (p : Profile) (h : Frodo.Ietf.Primitives) (c g q t : ℕ) (dummy : Msg p)
    (B : SourceOW p) :=
  Lemma2.correctedBound 1 c g q t (Fintype.card (Msg p)) (Fintype.card (Salt p))
    (avg (NoiseFull.profileLaw p (NoiseOWResult.target p)) (fun T =>
      (STSecret.oneKeyFailure (NoiseOWProfile.base p h T) (keygen_total p h T)).toReal))
    (advantage p h c (NoiseINDTests.win (NoiseOWProfile.model p h) c B dummy))
    (advantage p h c (NoiseINDTests.hit (NoiseOWProfile.model p h) c B dummy))

theorem fixed_bound (p : Profile) (h : Frodo.Ietf.Primitives) (c g q t : ℕ) (dummy : Msg p)
    (B : SourceOW p) :
    baseBound (NoiseFull.profileLaw p (NoiseOWResult.target p)) (NoiseOWProfile.base p h) (keygen_total p h)
      c g q t dummy (fun T pk => NoiseTape.freeze T (B pk)) = operationalBound p h c g q t dummy B := by
  have w := NoiseINDGame.mixed_advantage (NoiseOWResult.target p) (NoiseOWProfile.model p h) c
    (NoiseINDTests.win (NoiseOWProfile.model p h) c B dummy)
  have v := NoiseINDGame.mixed_advantage (NoiseOWResult.target p) (NoiseOWProfile.model p h) c
    (NoiseINDTests.hit (NoiseOWProfile.model p h) c B dummy)
  simp only [NoiseINDTests.freeze_win] at w
  simp only [NoiseINDTests.freeze_hit] at v
  unfold operationalBound baseBound advantage
  rw [w,v]

/-- The two public-key-only tests in each bound are legal for every law
of the shared expansion coefficients, including the rounded-Gaussian law. -/
theorem tests_total (p : Profile) (h : Frodo.Ietf.Primitives) (L : PMF ℤ) (c : ℕ) (dummy : Msg p) (B : SourceOW p) :
    let P := NoiseOWProfile.model p h
    let game := AdaptiveNoise.game (AdaptiveNoise.profileSeed p) (AdaptiveNoise.slots p.n) L
    (game (NoiseINDGame.experiment P c (NoiseINDTests.win P c B dummy))) none = 0 ∧
    (game (NoiseINDGame.experiment P c (NoiseINDTests.hit P c B dummy))) none = 0 := by
  intro P game
  have tot := baseTests_total (NoiseFull.profileLaw p L) (NoiseOWProfile.base p h) (keygen_total p h)
    c dummy (fun T pub => NoiseTape.freeze T (B pub))
  have w := NoiseINDGame.mixture_experiment L P c (NoiseINDTests.win P c B dummy)
  have v := NoiseINDGame.mixture_experiment L P c (NoiseINDTests.hit P c B dummy)
  simp only [NoiseINDTests.freeze_win] at w
  simp only [NoiseINDTests.freeze_hit] at v
  dsimp only [game]
  rw [← w,← v]
  exact tot

/-- A single ideal shared-expansion service realizes the four base IND tests
for each profile and each source participant obeying the pathwise caps. -/
theorem indCCA_to_live_IND {u : ℕ} [NeZero u] (p : Profile) (h : Frodo.Ietf.Primitives)
    (c qK qE qG qF qD mult : ℕ) (dummy : NoiseOWProfile.Msg p) (A : ClassicalNoise.Attack p u)
    (hk : ∀ k, Within NoiseTapeSelect.keyCost (A k) qK) (he : ∀ k, Within NoiseTapeSelect.encCost (A k) qE)
    (hg : ∀ k, Within gCost (A k) qG)
    (hf : ∀ k, Within NoiseTapeSelect.fCost (A k) qF) (hd : ∀ k, Within NoiseTapeSelect.dCost (A k) qD)
    (legal : ∀ t, probFailure (cca (NoiseOWProfile.base p h t) c (participant A t)) = 0) :
    let P := NoiseOWProfile.base p h
    let old := NoiseFull.profileLaw p (AdaptiveNoise.signedLaw p)
    let e := UCandidateMachine.knownLimit u qF qD
    let messages := Fintype.card (NoiseOWProfile.Msg p)
    let salts := Fintype.card (NoiseOWProfile.Salt p)
    mixedAdv old (fun t => cca (P t) c (participant A t)) ≤
      (u:ℝ)*coefficientFactor p (NoiseTapeSelect.count p u c qK qE qF qD)
        (min 1 (operationalBound p h c (qG+(if u=1 then 0 else qD)+(u-1)*c)
          e mult dummy (NoiseTapeSelect.solver (NoiseOWProfile.model p h) c dummy A))) +
      ((c*u*(u-1):ℕ):ℝ)*coefficientFactor p (64*p.n+128)
        (min 1 (operationalBound p h 1 1 0 1 dummy (NoiseINDPair.solver (S:=NoiseOWProfile.Salt p) (NoiseOWProfile.model p h)))) +
      ((u*c:ℕ):ℝ)*avg old (fun t => (STSecret.oneKeyFailure (P t) (keygen_total p h t)).toReal) +
      (((u*e:ℕ):ℝ)/messages + Lemma4MultiUser.guessingTerm u c qD messages salts) := by
  have src := ClassicalINDSource.indCCA_to_frozen_tests p h c qK qE qG qF qD mult dummy A hk he hg hf hd legal
  dsimp only at src ⊢
  simpa only [fixed_bound] using src

end
end Frodo.Security.ClassicalOperationalIND

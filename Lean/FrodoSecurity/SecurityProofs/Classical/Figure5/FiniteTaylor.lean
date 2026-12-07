import SecurityProofs.Classical.Figure5.FiniteGaussian
import SecurityProofs.Classical.Figure5.GaussianNormalizer
import SecurityProofs.Classical.Figure5.GaussianTaylor

/-! Finite-coin Gaussian tables using rational Taylor integration and an
outward-rounded half-angle bound for the Gaussian normalizer. -/
namespace Frodo.Security.Figure5FiniteTaylor
open Frodo.KEM (Profile)
open Frodo.Ietf (Primitives)
open Figure5FiniteGaussian
open AdaptiveNoise Figure5Profile
open Figure5CoeffRecovery (ListProg tester)
open scoped Classical
attribute [local instance] Figure5Profile.bytesSampler

def lower (p : Profile) (order prec : ℕ) :=
  Figure5GaussianTaylor.bin p order (Figure5GaussianNormalizer.normalizer prec)

def compile (p : Profile) (b r order prec : ℕ) := table b r (lower p order prec)

theorem gap (p : Profile) (b r order prec : ℕ) (K : ℤ → PMF X) (x : X) :
    |(((model b r (lower p order prec)).bind K) x).toReal -
      (((NoiseOWGaussian.law (NoiseOWGaussian.scale p)).bind K) x).toReal| ≤
      (discrepancy b r (lower p order prec):ℝ) :=
  sample_gap p b r _ (Figure5GaussianTaylor.bin_nonneg p order _)
    (Figure5GaussianTaylor.bin_le p order _ (Figure5GaussianNormalizer.normalizer_le prec)) K x

/-- Only the evaluator for the shared noise coefficients changes. The
honest key, challenge encryption, tester and sharing at repeated seeds are
the Figure 5 experiment. -/
theorem ind (p : Profile) (base : Primitives) (g : ℕ) (B : ListProg p) (b r order prec k e : ℕ)
    (hk : ∀ pk c, USimulation.Within (NoiseTape.weight 1 0) (B pk c) k)
    (he : ∀ pk c, USimulation.Within (NoiseTape.weight 0 1) (B pk c) e) :
    Figure5CoeffRecovery.gaussianAdvantage p base g B ≤
      2*|(game (profileSeed p) (slots p.n) (model b r (lower p order prec))
        (NoiseINDGame.experiment (Figure5CoeffPKE.model p base) 1 (tester p g B)) (some true)).toReal-1/2| +
      2*((((1+k)*(16*p.n)+(1+e)*(16*p.n+64)):ℕ):ℝ)*(discrepancy b r (lower p order prec):ℝ) :=
  model_ind p base g B b r _ (Figure5GaussianTaylor.bin_nonneg p order _)
    (Figure5GaussianTaylor.bin_le p order _ (Figure5GaussianNormalizer.normalizer_le prec)) k e hk he

end Frodo.Security.Figure5FiniteTaylor

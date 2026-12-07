import SecurityProofs.Classical.Figure5.FreshINDAverage
import SecurityProofs.Figure5.FreshPKE

/-! Expose the two hidden expansion addresses in the shared-oracle IND tester
and express the normalized advantage as a difference of acceptance laws. -/
namespace Frodo.Security.Figure5FreshIND
open Frodo Ietf Games OracleComp Figure5Profile AdaptiveNoise Figure5CoeffRecovery
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
attribute [local instance] bytesSampler
open private Figure5RevealListIND.branch Figure5RevealListIND.repaired from SecurityProofs.Figure5.RevealListIND

def probe (p : Profile) (base : Primitives) (g : ℕ) (B : ListProg p) (b : Bool)
    (j r : Seed p) (T : NoiseTape.Tables p) : ProbComp Bool :=
  Figure5FreshPKE.atRows p base g B b (T .key j) (T .enc r) T

/-- The key and encryption seed are drawn independently of each other, of
the public matrix seed and target message, and of the shared noise table. -/
def branchLaw (p : Profile) (base : Primitives) (g : ℕ) (B : ListProg p) (μ : PMF ℤ) (b : Bool) :
    PMF (Option Bool) :=
  (NoiseFull.profileLaw p μ).bind fun T =>
    (PMF.uniformOfFintype (Seed p)).bind fun j =>
      (PMF.uniformOfFintype (Seed p)).bind fun r => (evalDist (probe p base g B b j r T)).run

def seedPair (p : Profile) : PMF (Seed p × Seed p) :=
  (PMF.uniformOfFintype (Seed p)).bind fun j =>
    (PMF.uniformOfFintype (Seed p)).map (fun r => (j,r))

theorem branchLaw_pair (p : Profile) (base : Primitives) (g : ℕ) (B : ListProg p) (μ : PMF ℤ) (b : Bool) :
    branchLaw p base g B μ b = (NoiseFull.profileLaw p μ).bind fun T =>
      (seedPair p).bind fun s => (evalDist (probe p base g B b s.1 s.2 T)).run := by
  simp only [branchLaw,seedPair,PMF.bind_bind,PMF.bind_map,Function.comp_def]

private def original (p : Profile) (base : Primitives) (g : ℕ) (B : ListProg p) (T : NoiseTape.Tables p) :=
  Figure5RevealListIND.branch (Figure5CoeffPKE.frozen p base T) (Vector.replicate p.secBytes 0) g
    (fun pk c => NoiseTape.fixed T (B pk c))

private def scored (p : Profile) (base : Primitives) (g : ℕ) (B : ListProg p) (T : NoiseTape.Tables p) :=
  Lemma2.experiment (NoiseTape.base (Figure5CoeffPKE.model p base) T) 1
    (fun pub => NoiseINDGame.freeze T (tester p g B pub))

private theorem scored_closed (p : Profile) (base : Primitives) (g : ℕ) (B : ListProg p) (T : NoiseTape.Tables p) :
    scored p base g B T = STChallenge.bitGame (original p base g B T) := by
  simp only [scored,Figure5CoeffPKE.base_eq,fixed_tester,Lemma2.experiment,Figure5RevealListIND.closed,original]

private theorem scored_total (p : Profile) (base : Primitives) (g : ℕ) (B : ListProg p) (T : NoiseTape.Tables p) :
    probFailure (scored p base g B T) = 0 := by
  simp only [scored,Figure5CoeffPKE.base_eq,fixed_tester,Lemma2.experiment]
  exact Figure5RevealListIND.complete _ (Figure5CoeffPKE.total p base T) _ _ _

private theorem move_last {X Y Z A : Type} (x : PMF X) (y : PMF Y) (z : PMF Z) (f : X → Y → Z → PMF A) :
    (x.bind fun i => y.bind fun j => z.bind fun k => f i j k) =
      (z.bind fun k => x.bind fun i => y.bind fun j => f i j k) := by
  calc
    _ = x.bind (fun i => z.bind fun k => y.bind fun j => f i j k) :=
      congrArg x.bind (funext fun i => PMF.bind_comm y z (f i))
    _ = _ := PMF.bind_comm x z _

private theorem fixed_branch (p : Profile) (base : Primitives) (g : ℕ) (B : ListProg p)
    (T : NoiseTape.Tables p) (b : Bool) :
    (evalDist (original p base g B T b)).run =
      (PMF.uniformOfFintype (Seed p)).bind fun j =>
        (PMF.uniformOfFintype (Seed p)).bind fun r => (evalDist (probe p base g B b j r T)).run := by
  have coin : ($ᵗ (Seed p)) = Games.uniform (Seed p) := rfl
  simp only [original,Figure5RevealListIND.branch,Figure5CoeffPKE.frozen,coins,bind_assoc,pure_bind,
    coin,probe,Figure5FreshPKE.atRows,uniform_bind_law]
  apply congrArg (PMF.uniformOfFintype (Seed p)).bind
  funext j
  apply (move_last _ _ _ _).trans
  apply congrArg (PMF.uniformOfFintype (Seed p)).bind
  funext r
  apply congrArg (PMF.uniformOfFintype (Bytes 16)).bind
  funext z
  apply congrArg (PMF.uniformOfFintype (Field p)).bind
  funext m
  apply congrArg (fun q : ProbComp Bool => (evalDist q).run)
  congr 1
  funext xs
  by_cases hit : m ∈ xs.take g <;> simp [hit]

private theorem branch_mix (p : Profile) (base : Primitives) (g : ℕ) (B : ListProg p)
    (μ : PMF ℤ) (b : Bool) :
    NoiseMixture.mixture (NoiseFull.profileLaw p μ) (fun T => original p base g B T b) =
      branchLaw p base g B μ b := by
  simp only [NoiseMixture.mixture,fixed_branch,branchLaw]

theorem gaussian_eq (p : Profile) (base : Primitives) (g : ℕ) (B : ListProg p) :
    let Q := NoiseOWGaussian.law (NoiseOWGaussian.scale p)
    gaussianAdvantage p base g B =
      |(branchLaw p base g B Q true (some true)).toReal - (branchLaw p base g B Q false (some true)).toReal| := by
  dsimp only
  unfold gaussianAdvantage
  rw [← NoiseINDGame.mixed_advantage]
  exact (mixed_eq_gap _ (scored p base g B) (original p base g B)
    (scored_closed p base g B) (scored_total p base g B)).trans (by rw [branch_mix,branch_mix])

/-- The true branch encrypts the very message checked for membership.
Repairing a list abort before scoring can only increase recovery success. -/
theorem shared_recover_le_true (p : Profile) (base : Primitives) (g : ℕ) (B : ListProg p) (μ : PMF ℤ) :
    ((NoiseMixture.mixture (NoiseFull.profileLaw p μ) (fun T => NoiseTape.fixed T (recover p base g B)))
      (some true)).toReal ≤ (branchLaw p base g B μ true (some true)).toReal := by
  rw [←branch_mix,NoiseMixture.mixed_win,NoiseMixture.mixed_win]
  apply NoiseMixture.avg_mono _ (fun t => NoiseMixture.atom_range _) (fun t => NoiseMixture.atom_range _)
  intro T
  rw [fixed_recover]
  exact Figure5RevealListIND.repaired _ _ _ _

end
end Frodo.Security.Figure5FreshIND

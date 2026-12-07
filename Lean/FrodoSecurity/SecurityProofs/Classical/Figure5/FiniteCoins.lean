import SecurityProofs.Classical.Figure5.FiniteLookup
import SecurityProofs.Classical.Figure5.CoeffListWork
import SecurityProofs.Classical.Figure5.FreshAverage
import SecurityProofs.AppendixC.NoiseINDBudget

/-! Composition of a one-coefficient sampling error through the actual
memoizing expansion oracle and the ordinary Figure 5 list IND tester. -/
namespace Frodo.Security.Figure5FiniteCoins
open AdaptiveNoise OracleComp Figure5Profile
open Frodo.KEM (Profile)
open Frodo.Ietf (Primitives)
open Figure5CoeffRecovery (ListProg tester)
open scoped Classical ENNReal
noncomputable section
attribute [local instance] Figure5Profile.bytesSampler

private theorem raw_gap (P Q : PMF ℤ) (δ : ℝ) (dn : 0 ≤ δ)
    (step : ∀ (K : ℤ → PMF X) (x : X), |((P.bind K) x).toReal - ((Q.bind K) x).toReal| ≤ δ)
    (t : Raw ℤ X) (n : ℕ) (ok : AdaptiveNoise.Within t n) (x : X) :
    |(lazyLaw P t x).toReal - (lazyLaw Q t x).toReal| ≤ (n:ℝ)*δ := by
  induction t generalizing n with
  | pure => simpa only [lazyLaw,sub_self,abs_zero] using mul_nonneg (Nat.cast_nonneg n) dn
  | coin j next ih =>
    exact Figure5FreshAverage.bind_gap _ _ _ x _ (fun y => ih y n (ok y))
  | noise next ih =>
    cases n with
    | zero => contradiction
    | succ n =>
      let middle := ((Q.bind fun y => lazyLaw P (next y)) x).toReal
      have first := step (fun y => lazyLaw P (next y)) x
      have second := Figure5FreshAverage.bind_gap Q _ _ x _ (fun y => ih y n (ok y))
      apply (abs_sub_le _ middle _).trans
      change |((P.bind fun y => lazyLaw P (next y)) x).toReal - middle| +
        |middle-((Q.bind fun y => lazyLaw Q (next y)) x).toReal| ≤ _
      exact (add_le_add first second).trans_eq (by push_cast; ring)

/-- Only fresh rows incur error. The output may include abort, and the
experiment can choose its next query from earlier replies and private coins. -/
theorem profile_gap (p : Profile) (A : OracleComp (profileOracle p) X) (P Q : PMF ℤ) (δ : ℝ) (dn : 0 ≤ δ)
    (step : ∀ (K : ℤ → PMF (Option X)) (x : Option X), |((P.bind K) x).toReal - ((Q.bind K) x).toReal| ≤ δ)
    (k e : ℕ) (caps : FreshCaps (profileSeed p) (slots p.n) A.run ∅ (frodoCaps k e)) (x : Option X) :
    |(game (profileSeed p) (slots p.n) P A x).toReal - (game (profileSeed p) (slots p.n) Q A x).toReal| ≤
      ((k*(16*p.n) + e*(16*p.n+64):ℕ):ℝ)*δ := by
  have budget := budget_of_caps _ _ A.run ∅ (frodoCaps k e) caps
  have bound := within_expand _ _ A.run ∅ _ budget
  rw [frodo_width_budget] at bound
  unfold game
  rw [runTree_eq,runTree_eq]
  exact raw_gap P Q δ dn step _ _ bound x

private theorem cost_eq (k e : ℕ) : NoiseINDGame.callWeight k e = Figure5CoeffRecovery.testerCost k e 0 := by
  funext i; rcases i with ((n|⟨⟩)|⟨⟩) | (⟨⟩|⟨⟩) <;> rfl

theorem ind_caps (p : Profile) (base : Primitives) (g : ℕ) (B : ListProg p) (k e : ℕ)
    (hk : ∀ pk c, USimulation.Within (NoiseTape.weight 1 0) (B pk c) k)
    (he : ∀ pk c, USimulation.Within (NoiseTape.weight 0 1) (B pk c) e) :
    FreshCaps (profileSeed p) (slots p.n)
      (NoiseINDGame.experiment (Figure5CoeffPKE.model p base) 1 (tester p g B)).run ∅ (frodoCaps (1+k) (1+e)) := by
  apply NoiseTape.caps_of_within
  · have h := NoiseINDGame.experiment_budget (Figure5CoeffPKE.model p base) 1 (tester p g B) 1 0 k (fun pk =>
      by rw [cost_eq]; simpa only [Nat.zero_add] using Figure5CoeffRecovery.tester_budget p g B pk 1 0 0 k (hk _))
    simpa only [Nat.mul_zero,Nat.mul_one,Nat.add_zero,Nat.zero_add] using h
  · have h := NoiseINDGame.experiment_budget (Figure5CoeffPKE.model p base) 1 (tester p g B) 0 1 e (fun pk =>
      by rw [cost_eq]; simpa only [Nat.zero_add] using Figure5CoeffRecovery.tester_budget p g B pk 0 1 0 e (he _))
    simpa only [Nat.mul_zero,Nat.mul_one,Nat.add_zero,Nat.zero_add,Nat.add_comm e 1] using h

/-- A one-coefficient discrepancy δ adds at most twice the fresh-coefficient
budget times δ to the normalized Figure 5 IND advantage. -/
theorem ind_le (p : Profile) (base : Primitives) (g : ℕ) (B : ListProg p) (P : PMF ℤ) (δ : ℝ) (dn : 0 ≤ δ)
    (step : ∀ (K : ℤ → PMF (Option Bool)) (x : Option Bool), |((P.bind K) x).toReal -
      (((NoiseOWGaussian.law (NoiseOWGaussian.scale p)).bind K) x).toReal| ≤ δ)
    (k e : ℕ) (hk : ∀ pk c, USimulation.Within (NoiseTape.weight 1 0) (B pk c) k)
    (he : ∀ pk c, USimulation.Within (NoiseTape.weight 0 1) (B pk c) e) :
    Figure5CoeffRecovery.gaussianAdvantage p base g B ≤
      2*|(game (profileSeed p) (slots p.n) P
        (NoiseINDGame.experiment (Figure5CoeffPKE.model p base) 1 (tester p g B)) (some true)).toReal - 1/2| +
      2*((((1+k)*(16*p.n)+(1+e)*(16*p.n+64)):ℕ):ℝ)*δ := by
  have gap := profile_gap p _ P _ δ dn step (1+k) (1+e) (ind_caps p base g B k e hk he) (some true)
  rw [abs_sub_comm] at gap
  simpa only [mul_assoc] using! Figure5FreshAverage.ind_le_of_win_gap gap

end
end Frodo.Security.Figure5FiniteCoins

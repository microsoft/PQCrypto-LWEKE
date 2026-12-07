import SecurityProofs.Classical.Figure5.GaussianHorner
import SecurityProofs.Classical.Figure5.FreshJensen

/-! A concrete finite Gaussian sampler at every Frodo level: one 330-bit
uniform word selects a signed coefficient. A kernel-checked rational bound
on its single-test discrepancy is 2^-320. -/
namespace Frodo.Security.Figure5FiniteGaussian320
open Frodo.KEM (Profile)
open Frodo.Ietf (Primitives)
open Figure5FiniteGaussian Figure5FiniteTaylor Figure5GaussianHorner
open AdaptiveNoise Figure5Profile
open Figure5CoeffRecovery (ListProg tester)
open scoped Classical
attribute [local instance] Figure5Profile.bytesSampler

def radius (p : Profile) : ℕ :=
  match p.level with | .l640 => 64 | .l976 => 52 | .l1344 => 32

def compiledTable (p : Profile) : List (ℤ × ℕ) := compile p 330 (radius p) 500 180
def sample (p : Profile) : Fin (2^330) → ℤ := draw (compiledTable p)
noncomputable def law (p : Profile) : PMF ℤ := model 330 (radius p) (lower p 500 180)

set_option maxRecDepth 10000
set_option maxHeartbeats 5000000

private theorem level640 :
    certificate ⟨.l640,.standard,.aes⟩ 330 64 500 180 ≤ 1/2^320 := by
  rw [certificate,area_from_pair _ 500 64 416025 1568 (by decide) (by norm_num [Figure5GaussianRect.sd])]
  decide +kernel

private theorem level976 :
    certificate ⟨.l976,.standard,.aes⟩ 330 52 500 180 ≤ 1/2^320 := by
  rw [certificate,area_from_pair _ 500 52 275625 1058 (by decide) (by norm_num [Figure5GaussianRect.sd])]
  decide +kernel

private theorem level1344 :
    certificate ⟨.l1344,.standard,.aes⟩ 330 32 500 180 ≤ 1/2^320 := by
  rw [certificate,area_from_pair _ 500 32 105625 392 (by decide) (by norm_num [Figure5GaussianRect.sd])]
  decide +kernel

theorem precision (p : Profile) : discrepancy 330 (radius p) (lower p 500 180) ≤ 1/2^320 := by
  apply (discrepancy_le p 330 (radius p) 500 180).trans
  rcases p with ⟨l,v,g⟩
  cases l
  · exact level640
  · exact level976
  · exact level1344

/-- The single-coefficient claim tests the exact rounded-Gaussian PMF with
an arbitrary randomized continuation and arbitrary output atom. -/
theorem test_gap (p : Profile) (K : ℤ → PMF X) (x : X) :
    |(((law p).bind K) x).toReal - (((NoiseOWGaussian.law (NoiseOWGaussian.scale p)).bind K) x).toReal| ≤
      1/(2:ℝ)^320 :=
by
  apply (gap p 330 (radius p) 500 180 K x).trans
  have h := (Rat.cast_le (K := ℝ)).mpr (precision p)
  simpa only [Rat.cast_div, Rat.cast_one, Rat.cast_pow, Rat.cast_ofNat] using h

theorem comparisons (p : Profile) (u : Fin (2^330)) :
    Figure5FiniteGaussian.comparisons (compiledTable p) u ≤ 2*radius p+1 :=
  online_bound 330 (radius p) (lower p 500 180) u

def coefficientBudget (p : Profile) (k e : ℕ) := k*(16*p.n)+e*(16*p.n+64)

/-- A full finite tape containing one 330-bit word per budgeted coefficient
gives exactly the same experiment as lazy sampling. The program's private
uniform choices stay live in the replay. -/
theorem coin_tape (p : Profile) (A : OracleComp (profileOracle p) X) (k e : ℕ)
    (caps : FreshCaps (profileSeed p) (slots p.n) A.run ∅ (frodoCaps k e)) :
    let N := coefficientBudget p k e
    game (profileSeed p) (slots p.n) (law p) A =
      (Hybrid.inds N fun _ => PMF.uniformOfFintype (Fin (2^330))).bind fun tape =>
        replay none (expand (profileSeed p) (slots p.n) A.run ∅) N (fun i => sample p (tape i)) := by
  intro N
  have h := budget_of_caps _ _ A.run ∅ (frodoCaps k e) caps
  rw [frodo_width_budget] at h
  rw [game_eq_eager _ _ (law p) A N h]
  change ((Hybrid.inds N fun _ => (PMF.uniformOfFintype (Fin (2^330))).map (sample p)).bind _) = _
  rw [← Hybrid.inds_map N (fun _ => PMF.uniformOfFintype (Fin (2^330))) (fun _ => sample p),PMF.bind_map]
  rfl

noncomputable def advantage (p : Profile) (base : Primitives) (g : ℕ) (B : ListProg p) : ℝ :=
  2*|(game (profileSeed p) (slots p.n) (law p)
    (NoiseINDGame.experiment (Figure5CoeffPKE.model p base) 1 (tester p g B)) (some true)).toReal-1/2|

theorem ind_bound (p : Profile) (base : Primitives) (g : ℕ) (B : ListProg p) (k e : ℕ)
    (hk : ∀ pk c, USimulation.Within (NoiseTape.weight 1 0) (B pk c) k)
    (he : ∀ pk c, USimulation.Within (NoiseTape.weight 0 1) (B pk c) e) :
    Figure5CoeffRecovery.gaussianAdvantage p base g B ≤ advantage p base g B +
      2*(coefficientBudget p (1+k) (1+e):ℝ) / (2:ℝ)^320 := by
  simpa only [advantage,coefficientBudget,div_eq_mul_inv,one_mul] using
    Figure5FiniteCoins.ind_le p base g B (law p) (1/(2:ℝ)^320) (by positivity) (test_gap p) k e hk he

/-- The Table 3 recovery event can therefore use the finite-coin IND tester
inside the existing Rényi bound. -/
theorem recovery_bound (p : Profile) (base : Primitives) (g : ℕ) (B : ListProg p) (k e : ℕ)
    (hk : ∀ pk c, USimulation.Within (NoiseTape.weight 1 0) (B pk c) k)
    (he : ∀ pk c, USimulation.Within (NoiseTape.weight 0 1) (B pk c) e) :
    Figure5CoeffRecovery.rawSuccess p base g B ≤ Figure5CoeffRecovery.transfer p (1+k) (1+e)
      (min 1 (advantage p base g B + 2*(coefficientBudget p (1+k) (1+e):ℝ)/(2:ℝ)^320 +
        (g:ℝ)/(2:ℝ)^(8*p.secBytes))) := by
  apply (Figure5CoeffRecovery.gaussian_bound p base g B k e hk he).trans
  apply Figure5FreshJensen.transfer_mono
  · apply le_min zero_le_one
    unfold Figure5CoeffRecovery.gaussianAdvantage
    positivity
  · exact min_le_min_left _ (add_le_add_left (ind_bound p base g B k e hk he) _)

end Frodo.Security.Figure5FiniteGaussian320

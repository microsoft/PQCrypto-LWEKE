import SecurityProofs.Classical.Figure5.FreshHideCore
import SecurityProofs.Classical.Figure5.FreshResample

/-! Two independent hidden seeds permit the actual challenge rows to be
resampled while an adaptive classical list tester accesses the other rows. -/
namespace Frodo.Security.Figure5FreshHide
open OracleComp Figure5Profile AdaptiveNoise USimulation Figure5DecapGuess DeferredSampling
open Figure5FreshResample
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section

/-- The list program or final event may depend on both installed rows,
the old table, and auxiliary inputs fixed before the uniform seed draws. -/
theorem mean_gap (p : Profile) (T : NoiseTape.Tables p) (x : KeyRow p) (y : EncRow p)
    (A : OracleComp (profileOracle p) Bool) (k e : ℕ)
    (hk : Within (NoiseTape.weight 1 0) A k) (he : Within (NoiseTape.weight 0 1) A e) :
    |mean (fun j => mean (fun r => Pr (NoiseTape.fixed (patch p T j r x y) A))) - Pr (NoiseTape.fixed T A)| ≤
      (k:ℝ)/Fintype.card (Seed p)+(e:ℝ)/Fintype.card (Seed p) :=
  gap_of_agree p T (fun j r => patch p T j r x y)
    (fun j r s => patch_key_other p T j r s x y) (fun j r s => patch_enc_other p T j r s x y) A k e hk he

theorem uniform_gap (p : Profile) (T : NoiseTape.Tables p) (x : KeyRow p) (y : EncRow p)
    (A : OracleComp (profileOracle p) Bool) (k e : ℕ)
    (hk : Within (NoiseTape.weight 1 0) A k) (he : Within (NoiseTape.weight 0 1) A e) :
    |Pr (do let j ← Games.uniform (Seed p); let r ← Games.uniform (Seed p)
            NoiseTape.fixed (patch p T j r x y) A) - Pr (NoiseTape.fixed T A)| ≤
      (k:ℝ)/Fintype.card (Seed p)+(e:ℝ)/Fintype.card (Seed p) := by
  simp only [Pr,UCCAAverage.uniform_mass]
  exact mean_gap p T x y A k e hk he

private theorem uniform_atom {S V : Type} [Fintype S] [Nonempty S] (f : S → PMF V) (v : V) :
    (((PMF.uniformOfFintype S).bind f) v).toReal = mean (fun s => (f s v).toReal) := by
  rw [PMF.bind_apply,tsum_fintype,ENNReal.toReal_sum (fun s _ => ENNReal.mul_ne_top
    ((PMF.uniformOfFintype S).apply_ne_top s) ((f s).apply_ne_top v))]
  simp [PMF.uniformOfFintype_apply,ENNReal.toReal_mul,mean,div_eq_inv_mul,Finset.mul_sum]

/-- The same bound at the success atom of the full optional-output PMF.
Aborts retain their mass at `none`. -/
theorem pmf_gap (p : Profile) (T : NoiseTape.Tables p) (x : KeyRow p) (y : EncRow p)
    (A : OracleComp (profileOracle p) Bool) (k e : ℕ)
    (hk : Within (NoiseTape.weight 1 0) A k) (he : Within (NoiseTape.weight 0 1) A e) :
    |(((PMF.uniformOfFintype (Seed p)).bind fun j =>
        (PMF.uniformOfFintype (Seed p)).bind fun r =>
          (evalDist (NoiseTape.fixed (patch p T j r x y) A)).run) (some true)).toReal -
      ((evalDist (NoiseTape.fixed T A)).run (some true)).toReal| ≤
      (k:ℝ)/Fintype.card (Seed p)+(e:ℝ)/Fintype.card (Seed p) := by
  simp only [uniform_atom]
  exact mean_gap p T x y A k e hk he

end
end Frodo.Security.Figure5FreshHide

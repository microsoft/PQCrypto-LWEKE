import SecurityProofs.Classical.Figure5.CoeffListWork
import SecurityProofs.Classical.Figure5.RandomPairIND

/-! Choose a target user and a challenge slot inside one list tester.
The two choices are independent of the coefficient table and the PKE challenge.
Their average is taken on successful recovery before changing the noise law. -/
namespace Frodo.Security.Figure5CoeffPairList
open Frodo Ietf Games OracleComp Figure5Profile Figure5CoeffRecovery USimulation
open Frodo.KEM (Profile)
open scoped Classical ENNReal BigOperators
noncomputable section
attribute [local instance] Figure5Profile.bytesSampler

def mix (p : Profile) (u c : ℕ) [NeZero u] [NeZero c] (B : Fin u → Fin c → ListProg p) :
    ListProg p := fun pk body => do
  let js ← NoiseTape.draw (uniform (Fin u × Fin c))
  B js.1 js.2 pk body

theorem fixed_mix (p : Profile) (T : NoiseTape.Tables p) (u c : ℕ) [NeZero u] [NeZero c]
    (B : Fin u → Fin c → ListProg p) (pk : Pub p) (body : Body p) :
    NoiseTape.fixed T (mix p u c B pk body) =
      Figure5PublicRandomized.mix (uniform (Fin u × Fin c))
        (fun js pk body => NoiseTape.fixed T (B js.1 js.2 pk body)) pk body := by
  simp only [mix, Figure5PublicRandomized.mix, NoiseTape.fixed_bind, NoiseTape.fixed_draw]

theorem mix_budget (p : Profile) (u c : ℕ) [NeZero u] [NeZero c] (B : Fin u → Fin c → ListProg p)
    (pk : Pub p) (body : Body p) (k e n : ℕ)
    (h : ∀ j s, Within (NoiseTape.weight k e) (B j s pk body) n) :
    Within (NoiseTape.weight k e) (mix p u c B pk body) n :=
  (Within.bind (NoiseTape.draw_budget (uniform (Fin u × Fin c)) k e) (fun js => h js.1 js.2)).mono (Nat.zero_add n).le

/-- Conditional on an arbitrary fixed coefficient table, moving the random
pair selection into the list construction preserves the mean success mass. -/
theorem fixed_sum (p : Profile) (base : Primitives) (T : NoiseTape.Tables p) (u c g : ℕ)
    [NeZero u] [NeZero c] (B : Fin u → Fin c → ListProg p) :
    (∑ j, ∑ s, NoiseMixture.atom (NoiseTape.fixed T (recover p base g (B j s)))) =
      (u*c : ℕ) * NoiseMixture.atom (NoiseTape.fixed T (recover p base g (mix p u c B))) := by
  let P := Figure5CoeffPKE.frozen p base T
  let A := fun (js : Fin u × Fin c) pk body => NoiseTape.fixed T (B js.1 js.2 pk body)
  let x := fun (j : Fin u) (s : Fin c) =>
    NoiseMixture.atom (Figure5RevealListIND.recover g P (A (j,s)))
  have eq := congrArg ENNReal.toReal (Figure5PublicRandomized.commute P g (uniform (Fin u × Fin c)) A true)
  rw [UCCAAverage.uniform_mass] at eq
  change (∑ js : Fin u × Fin c, x js.1 js.2) / Fintype.card (Fin u × Fin c) = _ at eq
  rw [Fintype.sum_prod_type, Fintype.card_prod, Fintype.card_fin, Fintype.card_fin] at eq
  simp only [fixed_recover, fixed_mix]
  change (∑ j, ∑ s, x j s) = (u*c : ℕ) * (probOutput
    (Figure5RevealListIND.recover g P (Figure5PublicRandomized.mix (uniform (Fin u × Fin c)) A)) true).toReal
  rw [← eq]
  have hn : ((u*c : ℕ) : ℝ) ≠ 0 := Nat.cast_ne_zero.mpr (mul_ne_zero (NeZero.ne u) (NeZero.ne c))
  exact (mul_div_cancel₀ _ hn).symm.trans (by ring)

/-- The raw expansion law samples the same hidden table for every part of the
recovery experiment, including the participant selected by the private coin. -/
theorem raw_sum (p : Profile) (base : Primitives) (u c g : ℕ) [NeZero u] [NeZero c]
    (B : Fin u → Fin c → ListProg p) :
    (∑ j, ∑ s, rawSuccess p base g (B j s)) =
      (u*c : ℕ) * rawSuccess p base g (mix p u c B) := by
  simp only [rawSuccess, NoiseMixture.mixed_win, ← Figure5MixtureSecurity.mean_eq_avg]
  simp_rw [← Figure5MixtureSecurity.mean_sum]
  simp only [fixed_sum, Figure5MixtureSecurity.mean_scale]

/-- Apply the change of law once to the random-pair recovery event. The
query budgets are uniform across the possible selected participants. -/
theorem gaussian_sum (p : Profile) (base : Primitives) (u c g k e : ℕ) [NeZero u] [NeZero c]
    (B : Fin u → Fin c → ListProg p)
    (hk : ∀ j s pk body, Within (NoiseTape.weight 1 0) (B j s pk body) k)
    (he : ∀ j s pk body, Within (NoiseTape.weight 0 1) (B j s pk body) e) :
    (∑ j, ∑ s, rawSuccess p base g (B j s)) ≤ (u*c : ℕ) * transfer p (1+k) (1+e)
      (min 1 (gaussianAdvantage p base g (mix p u c B) + (g:ℝ)/(2:ℝ)^(8*p.secBytes))) := by
  rw [raw_sum]
  exact mul_le_mul_of_nonneg_left (gaussian_bound p base g _ k e
    (fun pk body => mix_budget p u c B pk body 1 0 k (fun j s => hk j s pk body))
    (fun pk body => mix_budget p u c B pk body 0 1 e (fun j s => he j s pk body))) (Nat.cast_nonneg _)

end
end Frodo.Security.Figure5CoeffPairList

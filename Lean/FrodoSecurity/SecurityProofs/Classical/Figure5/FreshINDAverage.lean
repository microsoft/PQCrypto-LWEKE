import SecurityProofs.Classical.Figure5.CoeffRecovery

/-! The advantage of a shared-setup IND game is the absolute difference
of the acceptance probabilities averaged over the shared setup. -/
namespace Frodo.Security.Figure5FreshIND
open Frodo Games OracleComp NoiseMixture STChallenge
open scoped Classical ENNReal
noncomputable section

theorem mixed_eq_gap {T : Type} (π : PMF T) (ind : T → ProbComp Bool) (G : T → Bool → ProbComp Bool)
    (closed : ∀ t, ind t = bitGame (G t)) (complete : ∀ t, probFailure (ind t) = 0) :
    NoiseSignedAverage.mixedAdv π ind =
      |((mixture π (fun t => G t true)) (some true)).toReal -
        ((mixture π (fun t => G t false)) (some true)).toReal| := by
  have norm := AdaptiveNoise.mass_sum π
  have tind := (sum_bounded π (fun t => atom (ind t)) (fun t => atom_range _)).mul_left 2
  have tpos := sum_bounded π (fun t => atom (G t true)) (fun t => atom_range _)
  have tneg := sum_bounded π (fun t => atom (G t false)) (fun t => atom_range _)
  have rhs := (tind.sub norm).add tneg
  have eq : avg π (fun t => atom (G t true)) =
      2 * avg π (fun t => atom (ind t)) - 1 + avg π (fun t => atom (G t false)) := by
    rw [←tpos.tsum_eq,←rhs.tsum_eq]
    apply tsum_congr
    intro t
    have fixed := NoiseSigned.bit_exact (G t) ((closed t) ▸ complete t)
    rw [← closed] at fixed
    change atom (G t true) = 2 * (atom (ind t) - 1/2) + atom (G t false) at fixed
    change (π t).toReal * atom (G t true) =
      2*((π t).toReal * atom (ind t)) - (π t).toReal + (π t).toReal * atom (G t false)
    rw [fixed]
    ring
  simp only [NoiseSignedAverage.mixedAdv,mixed_win,eq]
  calc
    _ = |2 * (avg π (fun t => atom (ind t)) - 1/2)| := by rw [abs_mul,abs_of_pos (by norm_num : (0:ℝ)<2)]
    _ = _ := congrArg abs (by ring)

theorem uniform_bind_law {X Y : Type} [Fintype X] [Nonempty X] (f : X → ProbComp Y) :
    (evalDist (Games.uniform X >>= f)).run = (PMF.uniformOfFintype X).bind (fun x => (evalDist (f x)).run) := by
  rw [evalDist_bind,Games.uniform,evalDist_uniformSelectFinset,dif_pos Finset.univ_nonempty]
  simp [PMF.uniformOfFintype,OptionT.bind,OptionT.lift,OptionT.mk,OptionT.run,bind,pure,PMF.bind_bind,
    PMF.pure_bind,Function.comp_def]

end
end Frodo.Security.Figure5FreshIND

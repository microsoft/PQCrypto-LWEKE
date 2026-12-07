import SecurityProofs.Figure5.MixtureList
import SecurityProofs.Shared.NoiseSignedAverage

/-! Averaging a coherently oriented list test yields the win probability of
one experiment that samples the expansion table once for the ordinary
FrodoPKE challenger and its list-building adversary. -/
namespace Frodo.Security.Figure5MixtureList
open Frodo Frodo.Ietf Games OracleComp
open Frodo.KEM (Profile)
open Figure5Profile
open scoped Classical ENNReal
noncomputable section
attribute [local instance] bytesSampler
variable {T : Type}

/-- Both participants use the same setup, including on repeated requests. -/
def game (π : PMF T) (p : Profile) (pr : T → Primitives) (q : ℕ)
    (B : T → Figure5RevealListIND.Attack (Pub p) (Body p) (Field p)) : PMF (Option Bool) :=
  NoiseMixture.mixture π (fun t => listGame p (pr t) q (B t))

theorem game_total (π : PMF T) (p : Profile) (pr : T → Primitives) (q : ℕ)
    (B : T → Figure5RevealListIND.Attack (Pub p) (Body p) (Field p)) :
    game π p pr q B none = 0 :=
  NoiseSignedAverage.mixture_total _ _ (fun t => listGame_total p (pr t) q (B t))

/-- Normalized IND-CPA advantage under the actual shared setup. -/
def advantage (π : PMF T) (p : Profile) (pr : T → Primitives) (q : ℕ)
    (B : T → Figure5RevealListIND.Attack (Pub p) (Body p) (Field p)) : ℝ :=
  2 * |(game π p pr q B (some true)).toReal - 1/2|

theorem signed_eq [Fintype T] (π : PMF T) (p : Profile) (pr : T → Primitives) (q : ℕ)
    (B : T → Figure5RevealListIND.Attack (Pub p) (Body p) (Field p)) :
    (∑ t, (π t).toReal * signedList p (pr t) q (B t)) =
      2*((game π p pr q B (some true)).toReal - 1/2) := by
  have mass : ∑ t, (π t).toReal = 1 := by
    simpa only [tsum_fintype,AdaptiveNoise.mass] using (AdaptiveNoise.mass_sum π).tsum_eq
  simp only [game,NoiseMixture.mixed_win,NoiseMixture.avg,tsum_fintype]
  simp_rw [signedList,NoiseSigned.signed]
  change (∑ t, (π t).toReal*(2*(NoiseMixture.atom (listGame p (pr t) q (B t))-1/2))) = _
  calc
    _ = ∑ t, (2*((π t).toReal * NoiseMixture.atom (listGame p (pr t) q (B t)))-(π t).toReal) :=
      Finset.sum_congr rfl fun _ _ => by ring
    _ = _ := by rw [Finset.sum_sub_distrib,← Finset.mul_sum,mass]; ring

theorem signed_le [Fintype T] (π : PMF T) (p : Profile) (pr : T → Primitives) (q : ℕ)
    (B : T → Figure5RevealListIND.Attack (Pub p) (Body p) (Field p)) :
    (∑ t, (π t).toReal * signedList p (pr t) q (B t)) ≤ advantage π p pr q B := by
  rw [signed_eq]
  exact mul_le_mul_of_nonneg_left (le_abs_self _) (by norm_num)

end
end Frodo.Security.Figure5MixtureList

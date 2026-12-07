import SecurityProofs.Figure5.ExpansionFailure
import SecurityProofs.Figure5.ExpansionLaw
import SecurityProofs.Figure5.MixtureSecurity

/-! Average the actual seeded PKE correctness term from the Figure 5
reduction over one frozen table of ideal IETF expansion bytes. -/
namespace Frodo.Security.Figure5Expansion
open Frodo Ietf OracleComp Games AdaptiveNoise Figure5Profile
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
attribute [local instance] Figure5Profile.bytesSampler
set_option maxHeartbeats 650000

private def bad (p : Profile) (T : Table p) (sk se : Seed p) : Bool :=
  decide (noiseBad p (readSlots p .key (T .key sk)) (readSlots p .enc (T .enc se)))

private theorem zeroGame (p : Profile) (base : Primitives) (T : Table p) :
    zeroFailureGame p (primitives p base T) = (do
      let sk ← Games.uniform (Seed p)
      let _ ← Games.uniform (Bytes 16)
      let se ← Games.uniform (Seed p)
      return bad p T sk se) := by
  unfold zeroFailureGame
  simp only [Figure5Profile.pke,Games.Aligned.pke,Figure5Profile.coins]
  repeat' first | erw [bind_assoc] | erw [pure_bind]
  apply congrArg ((Games.uniform (Seed p)).bind)
  funext sk
  repeat' first | erw [bind_assoc] | erw [pure_bind]
  apply congrArg ((Games.uniform (Bytes 16)).bind)
  funext z
  repeat' first | erw [bind_assoc] | erw [pure_bind]
  apply congrArg ((Games.uniform (Seed p)).bind)
  funext se
  apply congrArg pure
  apply decide_eq_decide.mpr
  exact table_failure_iff p base T _ sk se _

private theorem fixed_failure (p : Profile) (base : Primitives) (T : Table p) :
    seededFailure p (primitives p base T) =
      DeferredSampling.mean fun sk => DeferredSampling.mean fun se =>
        if bad p T sk se then (1:ℝ) else 0 := by
  rw [seededFailure_eq_zeroFailureGame,zeroGame]
  simp only [UCCAAverage.uniform_mass,DeferredSampling.mean_const]
  apply congrArg DeferredSampling.mean
  funext sk
  apply congrArg DeferredSampling.mean
  funext se
  cases h : bad p T sk se <;> simp [h,probOutput_pure]

private theorem mean_test {T : Type} [Fintype T] (μ : PMF T) (f : T → Bool) :
    Figure5MixtureSecurity.mean μ (fun t => if f t then (1:ℝ) else 0) = ((μ.map f) true).toReal := by
  simp only [Figure5MixtureSecurity.mean,PMF.map_apply,tsum_fintype]
  rw [ENNReal.toReal_sum]
  · apply Finset.sum_congr rfl
    intro t _
    cases h : f t <;> simp [h]
  · intro t _
    split <;> simp [PMF.apply_ne_top]

private theorem uniform_swap {T X : Type} [Fintype T] [Fintype X] (μ : PMF T) (f : T → X → ℝ) :
    Figure5MixtureSecurity.mean μ (fun t => DeferredSampling.mean (f t)) =
      DeferredSampling.mean (fun x => Figure5MixtureSecurity.mean μ (fun t => f t x)) := by
  simp only [DeferredSampling.mean,div_eq_inv_mul,Figure5MixtureSecurity.mean_scale,Figure5MixtureSecurity.mean_sum]

/-- Exact probability of failure in the seeded Figure 5 reduction after one
ideal byte table is drawn and used for the entire experiment. -/
theorem mean_seededFailure_eq (p : Profile) (base : Primitives) :
    Figure5MixtureSecurity.mean (tableLaw p) (fun T => seededFailure p (primitives p base T)) =
      (tableFailureMass p).toReal := by
  simp only [fixed_failure,uniform_swap]
  have fixed (sk se : Seed p) :
      Figure5MixtureSecurity.mean (tableLaw p) (fun T => if bad p T sk se then (1:ℝ) else 0)
        = (tableFailureMass p).toReal := by
    rw [mean_test]
    apply congrArg ENNReal.toReal
    refine Eq.trans ?_ (bad_mass p sk se)
    apply congrArg (fun f => ((tableLaw p).map f) true)
    funext T
    apply decide_eq_decide.mpr
    rfl
  simp only [fixed,DeferredSampling.mean_const]

/-- The numerical Table 4 strict bound for the table-averaged seeded term. -/
theorem mean_seededFailure_lt (p : Profile) (base : Primitives) :
    Figure5MixtureSecurity.mean (tableLaw p) (fun T => seededFailure p (primitives p base T)) <
      (2:ℝ)^(-(FailureBounds.failureTenths (SamplerLaw.level p):ℝ)/10) := by
  rw [mean_seededFailure_eq]
  exact tableFailureMass_lt p

end
end Frodo.Security.Figure5Expansion

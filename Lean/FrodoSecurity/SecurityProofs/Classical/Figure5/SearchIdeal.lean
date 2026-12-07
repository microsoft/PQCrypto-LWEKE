import SecurityProofs.Classical.Figure5.SearchCCA

/-! Average the single recovery event over the shared ideal byte table.
An exceptional table is charged once across all receivers and slots. -/
namespace Frodo.Security.Figure5Expansion
open Frodo Ietf Games OracleComp USimulation Figure5Profile
open Figure5MixtureSecurity (mean game advantage mean_add mean_scale const_mean)
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
attribute [local instance] Figure5Profile.finitePub Figure5Profile.finiteSK Figure5Profile.bytesSampler
set_option maxHeartbeats 1500000

open private indicator_mean triv_atom from SecurityProofs.Figure5.IdealExpansionCCA

theorem ideal_of_recovery (p : Profile) (base : Primitives) (u c : ℕ) (A : Table p → Attacker p u)
    (H : Table p → ProbComp Bool) (g f d : ℕ)
    (ok : game (tableLaw p) p (primitives p base) u c A none = 0)
    (point : ∀ T legal (a : ℝ), 0 ≤ a →
      (∀ pk m ct, Figure5CipherAtom.atom (pke p (primitives p base T)) pk m ct ≤ a) →
      indAdvantage (runROM (indCCA (saltedFO (pke p (primitives p base T)) (wire p)) u c (A T))) legal ≤
        (u*c:ℕ)*(NoiseMixture.atom (H T) + searchCorrection p g f d (seededFailure p (primitives p base T)) a)) :
    advantage (game (tableLaw p) p (primitives p base) u c A) ok ≤
      (u*c:ℕ)*(((NoiseMixture.mixture (tableLaw p) H) (some true)).toReal +
        searchCorrection p g f d (table4 p) (seedMass p)) +
      (if u*c=0 ∨ d=0 then 0 else 1/(2:ℝ)^exceptionBits p) := by
  let N := u*c
  let μ := tableLaw p
  let source := fun T => runROM (indCCA (saltedFO (pke p (primitives p base T)) (wire p)) u c (A T))
  let D := fun T => seededFailure p (primitives p base T)
  let B := Figure5ExpansionAtom.Bad p base
  let E := fun T => if N=0 ∨ d=0 then (0:ℝ) else if B T then 1 else 0
  let K := fun T => searchCorrection p g f d (D T) (seedMass p)
  have pos : 0 ≤ seedMass p := by unfold seedMass; positivity
  have exceptional : mean μ E ≤ (if N=0 ∨ d=0 then 0 else 1/(2:ℝ)^exceptionBits p) := by
    by_cases absent : N=0 ∨ d=0
    · simp [E,absent,const_mean]
    · simp only [E,absent,if_false,indicator_mean,B,μ]
      exact (Figure5ExpansionAtom.bad_bound p base).trans_eq (exception_compact p)
  have corr : mean μ K ≤ searchCorrection p g f d (table4 p) (seedMass p) := by
    have key := mul_le_mul_of_nonneg_left (mean_seededFailure_lt p base).le (Nat.cast_nonneg g : 0 ≤ (g:ℝ))
    by_cases e : d=0 <;> simp only [K,D,μ,searchCorrection,table4,e,if_true,if_false,mean_add,mean_scale,const_mean] <;> linarith
  have localBound (T) (_ht : μ T ≠ 0) (legal) : indAdvantage (source T) legal ≤
      (N:ℝ)*(NoiseMixture.atom (H T) + K T) + E T := by
    let pr := primitives p base T
    by_cases bad : B T
    · by_cases absent : N=0 ∨ d=0
      · have h := point T legal 1 zero_le_one (triv_atom p pr)
        rcases absent with no | no
        · change u*c=0 at no
          simpa only [N,E,no,true_or,if_true,Nat.cast_zero,zero_mul,add_zero,source] using h
        · subst d
          simpa only [N,E,K,D,or_true,if_true,searchCorrection,Nat.cast_zero,zero_mul,add_zero,source] using h
      · have replay : 0 ≤ earlierReplayBound p g d := le_min (by positivity) (by positivity)
        have err : 0 ≤ D T := ENNReal.toReal_nonneg
        have kd : 0 ≤ (if d=0 then 0 else (g:ℝ)*D T) := by
          split
          · exact le_refl _
          · exact mul_nonneg (Nat.cast_nonneg _) err
        have rest : 0 ≤ K T :=
          add_nonneg (add_nonneg (add_nonneg (div_nonneg (Nat.cast_nonneg f) (pow_nonneg (by norm_num) _)) kd) (mul_nonneg (Nat.cast_nonneg _) pos)) replay
        have total : 0 ≤ (N:ℝ)*(NoiseMixture.atom (H T) + K T) :=
          mul_nonneg (Nat.cast_nonneg _) (add_nonneg (NoiseMixture.atom_range _).1 rest)
        have r := NoiseMixture.atom_range (source T)
        rw [Games.indAdvantage_eq]
        change 2*|NoiseMixture.atom (source T)-1/2| ≤ _
        have h : |NoiseMixture.atom (source T)-1/2| ≤ 1/2 :=
          abs_le.mpr ⟨by linarith [r.1],by linarith [r.2]⟩
        simp only [E,absent,bad,if_false,if_true]
        linarith only [h,total]
    · have h := point T legal (seedMass p) pos (Figure5ExpansionAtom.good_atom p base T bad)
      simpa only [E,bad,if_false,ite_self,add_zero] using h
  apply (Figure5MixtureSecurity.normalized_le μ source ok _ (fun T ht => localBound T ht _)).trans
  rw [mean_add,mean_scale,mean_add,Figure5MixtureSecurity.mean_win]
  exact add_le_add (mul_le_mul_of_nonneg_left (add_le_add_right corr _) (Nat.cast_nonneg _)) exceptional

end
end Frodo.Security.Figure5Expansion

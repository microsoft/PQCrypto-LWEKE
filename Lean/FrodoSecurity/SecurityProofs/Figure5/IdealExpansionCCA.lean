import SecurityProofs.Figure5.MixtureBase
import SecurityProofs.Figure5.ExpansionAtomProfile
import SecurityProofs.Figure5.ExpansionExponents
import SecurityProofs.Figure5.ExpansionCorrectness

/-! Literal Figure 5 under one public ideal noise-expansion table. Across
all users and challenge slots we pay at most once for an exceptional table.
The only computational terms are ordinary list-test IND-CPA advantages in
which challenger and tester share the sampled table. -/
namespace Frodo.Security.Figure5Expansion
open Frodo Ietf Games OracleComp USimulation Figure5Profile
open Figure5DecapGuess (gCost fCost)
open Figure5CrossReject (decapsCost)
open Figure5MixtureSecurity (mean game advantage)
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
attribute [local instance] Figure5Profile.finitePub Figure5Profile.finiteSK Figure5Profile.bytesSampler
set_option maxHeartbeats 1250000

def seedMass (p : Profile) : ℝ := 1/(2:ℝ)^(8*p.seedSEBytes)
def table4 (p : Profile) : ℝ := (2:ℝ)^(-(FailureBounds.failureTenths (SamplerLaw.level p):ℝ)/10)

private theorem nonnegative_total (p : Profile) (pr : Primitives) (u c : ℕ)
    (L : Fin u → Fin c → Figure5RevealListIND.Attack (Pub p) (Body p) (Field p))
    (g f d : ℕ) (δ a : ℝ) (hδ : 0 ≤ δ) (ha : 0 ≤ a) :
    0 ≤ (∑ j : Fin u, ∑ s : Fin c, signedList p pr g (L j s)) +
      (u*c:ℕ)*spreadCorrection p g f d δ a := by
  let k := spreadCorrection p g f d δ a
  have h₁ : 0 ≤ earlierReplayBound p g d := le_min (by positivity) (by positivity)
  have h₂ : 0 ≤ (if d=0 then 0 else (g:ℝ)*δ) := by split <;> positivity
  have h₃ : 0 ≤ (d:ℝ)*a := by positivity
  have low : (g:ℝ)/(2:ℝ)^(8*p.secBytes) ≤ k := by
    dsimp only [k,spreadCorrection]
    rw [add_div]
    linarith only [h₁,h₂,h₃,show 0 ≤ (f:ℝ)/(2:ℝ)^(8*p.secBytes) by positivity]
  have term (j : Fin u) (s : Fin c) : 0 ≤ signedList p pr g (L j s)+k :=
    (signedList_guess_nonneg p pr g _).trans (add_le_add_right low _)
  have all := Finset.sum_nonneg (s:=Finset.univ) (fun j _ =>
    Finset.sum_nonneg (s:=Finset.univ) (fun s _ => term j s))
  simpa only [Finset.sum_add_distrib,Finset.sum_const,Finset.card_univ,Fintype.card_fin,nsmul_eq_mul,
    Nat.cast_mul,mul_assoc,k] using all

private theorem indicator_mean {T : Type} [Fintype T] (μ : PMF T) (B : T → Prop) :
    mean μ (fun t => if B t then 1 else 0) = (μ.toOuterMeasure {t | B t}).toReal := by
  rw [PMF.toOuterMeasure_apply,tsum_fintype,ENNReal.toReal_sum]
  · apply Finset.sum_congr rfl
    intro t _
    by_cases h : B t <;> simp [Set.indicator_apply,h]
  · intro t _
    by_cases h : B t <;> simp [Set.indicator_apply,h,PMF.apply_ne_top]

private theorem triv_atom (p : Profile) (pr : Primitives) (pk : Pub p) (m : Field p) (ct : Body p) :
    Figure5CipherAtom.atom (pke p pr) pk m ct ≤ 1 := by
  apply le_trans (DeferredSampling.mean_le _ (fun _ => 1) (fun r => ?_)) (DeferredSampling.mean_const _).le
  unfold Figure5CipherAtom.eqScore
  split <;> norm_num

/-- Transfer a family of consistently oriented single-challenge list tests
through the shared expansion table, including a single exceptional event. -/
theorem ideal_indCCA_of (p : Profile) (base : Primitives) (u c : ℕ) (A : Table p → Attacker p u)
    (L : Table p → Fin u → Fin c → Figure5RevealListIND.Attack (Pub p) (Body p) (Field p))
    (g f d : ℕ) (ok : game (tableLaw p) p (primitives p base) u c A none = 0)
    (point : ∀ T legal (a : ℝ), 0 ≤ a →
      (∀ pk m ct, Figure5CipherAtom.atom (pke p (primitives p base T)) pk m ct ≤ a) →
      indAdvantage (runROM (indCCA (saltedFO (pke p (primitives p base T)) (wire p)) u c (A T))) legal ≤
        (∑ j : Fin u, ∑ s : Fin c, signedList p (primitives p base T) g (L T j s)) +
          (u*c:ℕ)*spreadCorrection p g f d (seededFailure p (primitives p base T)) a) :
    advantage (game (tableLaw p) p (primitives p base) u c A) ok ≤
      (∑ j : Fin u, ∑ s : Fin c, Figure5MixtureList.advantage (tableLaw p) p (primitives p base) g
        (fun T => L T j s)) +
      (u*c:ℕ)*spreadCorrection p g f d (table4 p) (seedMass p) +
      (if u*c=0 ∨ d=0 then 0 else 1/(2:ℝ)^exceptionBits p) := by
  let N := u*c
  let B := Figure5ExpansionAtom.Bad p base
  let E := fun T => if N=0 ∨ d=0 then (0:ℝ) else if B T then 1 else 0
  have pos : 0 ≤ seedMass p := by unfold seedMass; positivity
  have exceptional : mean (tableLaw p) E ≤ (if N=0 ∨ d=0 then 0 else 1/(2:ℝ)^exceptionBits p) := by
    by_cases absent : N=0 ∨ d=0
    · simp [E,absent,Figure5MixtureSecurity.const_mean]
    · simp only [E,absent,if_false,indicator_mean,B]
      exact (Figure5ExpansionAtom.bad_bound p base).trans_eq (exception_compact p)
  apply le_trans _ (add_le_add_right exceptional _)
  apply Figure5MixtureBase.list_sum_bound (tableLaw p) p (primitives p base) u c A L g f d (table4 p) (seedMass p)
    E (fun T => seededFailure p (primitives p base T)) (fun _ => seedMass p)
    (mean_seededFailure_lt p base).le (Figure5MixtureSecurity.const_mean _ _).le ok
  intro T _ legal
  let pr := primitives p base T
  by_cases bad : B T
  · by_cases absent : N=0 ∨ d=0
    · have h := point T legal 1 zero_le_one (triv_atom p pr)
      rcases absent with no | no
      · change u*c=0 at no
        simpa only [N,E,no,true_or,if_true,Nat.cast_zero,zero_mul,add_zero,pr] using h
      · subst d
        simpa only [N,E,or_true,if_true,spreadCorrection,Nat.cast_zero,zero_mul,add_zero,pr] using h
    · have total := nonnegative_total p pr u c (L T) g f d (seededFailure p pr) (seedMass p) ENNReal.toReal_nonneg pos
      have r := NoiseMixture.atom_range (runROM (indCCA (saltedFO (pke p pr) (wire p)) u c (A T)))
      rw [Games.indAdvantage_eq]
      change 2 * |NoiseMixture.atom _ - 1/2| ≤ _
      simp only [E,absent,bad,if_false,if_true]
      have h : |NoiseMixture.atom (runROM (indCCA (saltedFO (pke p pr) (wire p)) u c (A T))) - 1/2| ≤ 1/2 :=
        abs_le.mpr ⟨by linarith [r.1],by linarith [r.2]⟩
      have bounded : 2 * |NoiseMixture.atom (runROM (indCCA (saltedFO (pke p pr) (wire p)) u c (A T))) - 1/2| ≤ (1:ℝ) := by linarith only [h]
      exact bounded.trans (by simpa only [zero_add] using add_le_add_left total (1:ℝ))
  · have h := point T legal (seedMass p) pos (Figure5ExpansionAtom.good_atom p base T bad)
    simpa only [E,bad,if_false,ite_self,add_zero] using h

/-- Sharp numerical additive terms for ideal expansion. The exceptional-table
probability is charged only when the game can issue both challenges and
decapsulations. All original oracle-query budgets are pathwise. -/
theorem ideal_indCCA (p : Profile) (base : Primitives) (u c : ℕ) (A : Table p → Attacker p u)
    (qG qF d : ℕ) (hg : ∀ T pub, Within gCost (A T pub) qG)
    (hf : ∀ T pub, Within fCost (A T pub) qF) (hd : ∀ T pub, Within decapsCost (A T pub) d)
    (ok : game (tableLaw p) p (primitives p base) u c A none = 0) :
    let N := u*c
    let g := qG+(N-1)+d
    let f := qF+(N-1)+2*d
    advantage (game (tableLaw p) p (primitives p base) u c A) ok ≤
      (∑ j : Fin u, ∑ s : Fin c, Figure5MixtureList.advantage (tableLaw p) p (primitives p base) g
        (fun T => pairList p (primitives p base T) c (A T) j s)) +
      (N:ℝ)*spreadCorrection p g f d (table4 p) (seedMass p) +
      (if N=0 ∨ d=0 then 0 else 1/(2:ℝ)^exceptionBits p) := by
  apply ideal_indCCA_of p base u c A (fun T => pairList p (primitives p base T) c (A T)) _ _ d ok
  intro T legal a nn cap
  let pr := primitives p base T
  have h := multi_to_signed_atom p pr u c (A T) qG qF d (hg T) (hf T) (hd T) legal
    (fun _ => a) (fun _ => nn) cap
  simpa only [UCCAAverage.expect_const _ (real_keys p pr)] using h

end
end Frodo.Security.Figure5Expansion

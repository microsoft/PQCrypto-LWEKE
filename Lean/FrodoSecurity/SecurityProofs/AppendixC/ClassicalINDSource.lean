import SecurityProofs.AppendixC.ClassicalSignedNoise
import SecurityProofs.AppendixC.NoiseINDPair

/-! Using the operational solver sources as inputs to the oriented Figure 6
reduction. The eager selector's private row table is sampled independently of
the public tagged noise expansions. -/
namespace Frodo.Security.ClassicalINDSource
open OracleComp Games USimulation NoiseMixture NoiseComposition NoiseSignedAverage ClassicalSignedNoise
open Lemma4Reduction UKeySeparation
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section

open ClassicalNoise
local instance bytesSampler (n : ℕ) : SelectableType (Frodo.Ietf.Bytes n) := STChallenge.finiteSampler _
local instance rangeSampler (p : Profile) (j : Unit ⊕ Unit) :
    SelectableType ((STU.Oracles (NoiseOWProfile.Msg p) (NoiseOWProfile.Salt p) (NoiseOWProfile.CT p)
      (NoiseOWProfile.Seed p) (NoiseOWProfile.Msg p)).range j) := by
  rcases j with ⟨⟩ | ⟨⟩ <;> exact bytesSampler _

/-- Normalized multiuser KEM advantage in the ideal shared-expansion model,
bounded by two corrected Figure 6 reductions in the rounded-Gaussian
experiment. Each one uses two ordinary IND advantages with a single hidden
setup shared across the PKE algorithm and its reduction simulator. -/
theorem indCCA_to_frozen_tests {u : ℕ} [NeZero u] (p : Profile) (h : Frodo.Ietf.Primitives)
    (c qK qE qG qF qD mult : ℕ) (dummy : NoiseOWProfile.Msg p) (A : ClassicalNoise.Attack p u)
    (hk : ∀ k, Within NoiseTapeSelect.keyCost (A k) qK) (he : ∀ k, Within NoiseTapeSelect.encCost (A k) qE)
    (hg : ∀ k, Within gCost (A k) qG)
    (hf : ∀ k, Within NoiseTapeSelect.fCost (A k) qF) (hd : ∀ k, Within NoiseTapeSelect.dCost (A k) qD)
    (legal : ∀ t, probFailure (cca (NoiseOWProfile.base p h t) c (participant A t)) = 0) :
    let P := NoiseOWProfile.base p h
    let old := NoiseFull.profileLaw p (AdaptiveNoise.signedLaw p)
    let newLaw := NoiseFull.profileLaw p (NoiseOWResult.target p)
    let e := UCandidateMachine.knownLimit u qF qD
    let messages := Fintype.card (NoiseOWProfile.Msg p)
    let salts := Fintype.card (NoiseOWProfile.Salt p)
    mixedAdv old (fun t => cca (P t) c (participant A t)) ≤
      (u:ℝ)*coefficientFactor p (NoiseTapeSelect.count p u c qK qE qF qD)
        (min 1 (baseBound newLaw P (keygen_total p h) c (qG+(if u=1 then 0 else qD)+(u-1)*c)
          e mult dummy (fun t pk => NoiseTape.freeze t (NoiseTapeSelect.solver (NoiseOWProfile.model p h) c dummy A pk)))) +
      ((c*u*(u-1):ℕ):ℝ)*coefficientFactor p (64*p.n+128)
        (min 1 (baseBound newLaw P (keygen_total p h) 1 1 0 1 dummy (fun t pk => NoiseTape.freeze t (NoiseINDPair.solver (S:=NoiseOWProfile.Salt p) (NoiseOWProfile.model p h) pk)))) +
      ((u*c:ℕ):ℝ)*avg old (fun t => (STSecret.oneKeyFailure (P t) (keygen_total p h t)).toReal) +
      (((u*e:ℕ):ℝ)/messages + Lemma4MultiUser.guessingTerm u c qD messages salts) := by
  intro P old newLaw e messages salts
  have qg (T) (pub) := NoiseOWSelectLaw.source_budget T (A pub) UQueryExtraction.gCost qG (hg pub)
  have ef : NoiseTapeSelect.fCost = Sum.elim UQueryExtraction.fCost (fun _ => 0) := by funext i; cases i <;> rfl
  have ed : NoiseTapeSelect.dCost = Sum.elim UQueryExtraction.dCost (fun _ => 0) := by funext i; cases i <;> rfl
  have qf (T) (pub) := NoiseOWSelectLaw.source_budget T (A pub) UQueryExtraction.fCost qF (ef ▸ hf pub)
  have qd (T) (pub) := NoiseOWSelectLaw.source_budget T (A pub) UQueryExtraction.dCost qD (ed ▸ hd pub)
  have ow_upper (f : NoiseTape.Tables p → ℝ) (bounds : ∀ z, f z ∈ Set.Icc 0 1) : avg newLaw f ≤ 1 := by
    have cmp := avg_mono newLaw bounds (g:=fun _ => 1) (fun _ => ⟨zero_le_one, le_rfl⟩) (fun z => (bounds z).2)
    have norm : (∑' z, (newLaw z).toReal) = 1 := (AdaptiveNoise.mass_sum newLaw).tsum_eq
    simpa only [avg, mul_one, norm] using cmp
  apply (mixed_cca old P (keygen_total p h) c qF qD dummy (participant A) qf qd legal).trans
  apply add_le_add_left; apply add_le_add_left; apply add_le_add
  · apply mul_le_mul_of_nonneg_left _ (by positivity)
    apply (selector_change p h c qK qE qF qD dummy A hk he hf hd).trans
    apply factor_mono _ _ _ (NoiseOWGaussian.order_gt_one p) _ (tsum_nonneg (fun _ => mul_nonneg ENNReal.toReal_nonneg ENNReal.toReal_nonneg))
    apply le_min (ow_upper _ (fun z => ow_range (P z) _ _))
    have select (z) : selectOW (P z) c dummy (participant A z) =
        ow (K:=NoiseOWProfile.Msg p) (P z) c (fun pk => NoiseTape.freeze z (NoiseTapeSelect.solver (NoiseOWProfile.model p h) c dummy A pk)) := by
      simp only [NoiseOWSelectLaw.freeze_solver]
      exact USelectLazy.search_eq (P z) c dummy (participant A z)
    apply (congrArg (avg newLaw) (funext select)).le.trans
    apply avg_ow (K:=NoiseOWProfile.Msg p)
    · simp only [NoiseOWSelectLaw.freeze_solver]
      exact fun z pub => USelectSolver.solver_g_budget (P z) c dummy (participant A z) pub qG qD (qg z) (qd z)
    · simp only [NoiseOWSelectLaw.freeze_solver]
      exact fun z pub => USelectSolver.solver_p_budget (P z) c dummy (participant A z) pub qF qD (qf z) (qd z)
  · apply mul_le_mul_of_nonneg_left _ (by positivity)
    apply (pair_change p h).trans
    apply factor_mono _ _ _ (NoiseOWGaussian.order_gt_one p) _ (tsum_nonneg (fun _ => mul_nonneg ENNReal.toReal_nonneg ENNReal.toReal_nonneg))
    apply le_min (ow_upper _ (fun z => ow_range (P z) _ _))
    simp only [NoiseINDPair.freeze_solver]
    apply avg_ow (K:=NoiseOWProfile.Msg p)
    · exact fun z pub => (pairSolver_budget (P z) pub).1
    · exact fun z pub => (pairSolver_budget (P z) pub).2.1

end
end Frodo.Security.ClassicalINDSource

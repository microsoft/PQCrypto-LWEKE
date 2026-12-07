import SecurityProofs.Shared.NoiseSigned
import SecurityProofs.Shared.NoiseSignedAverage
import SecurityProofs.AppendixC.ClassicalNoise

/-! Figures 7–8 with the Table 3 change of measure and the normalized
advantages of the four base IND tests executed with a shared Gaussian setup. -/
namespace Frodo.Security.ClassicalSignedNoise
open OracleComp Games USimulation NoiseMixture NoiseComposition NoiseSignedAverage
open Lemma4Reduction UKeySeparation
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false

section ordinary
variable {T PK SK C M S R K : Type}
  [Fintype PK] [Fintype SK] [Fintype C] [Fintype M] [Fintype S] [Fintype R] [Fintype K]
  [DecidableEq C] [DecidableEq M] [DecidableEq S] [DecidableEq R]
  [Nonempty M] [Nonempty S] [Nonempty R] [Nonempty K] [SelectableType R] [SelectableType K]
  [∀ j, SelectableType ((STU.Oracles M S C R K).range j)]

/-- Corrected Lemma 2 evaluated with the ordinary, mixed base experiments.
The setup is sampled before the base IND experiment's hidden bit. -/
def baseBound (μ : PMF T) (P : T → STU.Base PK SK C M R) (total : ∀ z, probFailure (P z).keygen = 0)
    (c g p t : ℕ) (dummy : M) (B : T → Lemma2.Attacker 1 PK M S C R) :=
  Lemma2.correctedBound 1 c g p t (Fintype.card M) (Fintype.card S)
    (avg μ (fun z => (STSecret.oneKeyFailure (P z) (total z)).toReal))
    (mixedAdv μ (fun z => Lemma2.experiment (P z) c (Lemma2.winTest (P z) c (B z) dummy)))
    (mixedAdv μ (fun z => Lemma2.experiment (P z) c (Lemma2.hitTest (P z) c (B z) dummy)))

/-- Both mixed ordinary tests terminate with a Boolean result. -/
theorem baseTests_total (μ : PMF T) (P : T → STU.Base PK SK C M R) (total : ∀ z, probFailure (P z).keygen = 0)
    (c : ℕ) (dummy : M) (B : T → Lemma2.Attacker 1 PK M S C R) :
    (mixture μ (fun z => Lemma2.experiment (P z) c (Lemma2.winTest (P z) c (B z) dummy))) none = 0 ∧
    (mixture μ (fun z => Lemma2.experiment (P z) c (Lemma2.hitTest (P z) c (B z) dummy))) none = 0 :=
  ⟨mixture_total _ _ (fun z => Lemma2.winTest_total (P z) (total z) c (B z) dummy),
   mixture_total _ _ (fun z => Lemma2.hitTest_total (P z) (total z) c (B z) dummy)⟩

theorem avg_ow (μ : PMF T) (P : T → STU.Base PK SK C M R) (total : ∀ z, probFailure (P z).keygen = 0)
    (c g p t : ℕ) (dummy : M) (B : T → Lemma2.Attacker 1 PK M S C R)
    (hg : ∀ z pk, Within STEventTrace.hashCost (B z pk) g)
    (hp : ∀ z pk, Within pcoCost (B z pk) p) :
    avg μ (fun z => ow (K:=K) (P z) c (B z)) ≤ baseBound μ P total c g p t dummy B := by
  apply averaged
  · exact fun z => ow_range (K:=K) (P z) c (B z)
  · exact fun z => delta_range (P z) (total z)
  · exact fun z => NoiseSigned.owPCA_le_signed (K:=K) (P z) (total z) 1 c g p t dummy (B z) (hg z) (hp z)

end ordinary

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
theorem indCCA_to_mixed_base {u : ℕ} [NeZero u] (p : Profile) (h : Frodo.Ietf.Primitives)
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
          e mult dummy (fun t => USelectLazy.solver (P t) c dummy (participant A t)))) +
      ((c*u*(u-1):ℕ):ℝ)*coefficientFactor p (64*p.n+128)
        (min 1 (baseBound newLaw P (keygen_total p h) 1 1 0 1 dummy (fun t => pairSolver (S:=NoiseOWProfile.Salt p) (P t)))) +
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
    apply avg_ow (K:=NoiseOWProfile.Msg p)
    · exact fun z pub => USelectLazy.solver_g_budget (P z) c dummy (participant A z) pub qG qD (qg z) (qd z)
    · exact fun z pub => USelectLazy.solver_p_budget (P z) c dummy (participant A z) pub qF qD (qf z) (qd z)
  · apply mul_le_mul_of_nonneg_left _ (by positivity)
    apply (pair_change p h).trans
    apply factor_mono _ _ _ (NoiseOWGaussian.order_gt_one p) _ (tsum_nonneg (fun _ => mul_nonneg ENNReal.toReal_nonneg ENNReal.toReal_nonneg))
    apply le_min (ow_upper _ (fun z => ow_range (P z) _ _))
    apply avg_ow (K:=NoiseOWProfile.Msg p)
    · exact fun z pub => (pairSolver_budget (P z) pub).1
    · exact fun z pub => (pairSolver_budget (P z) pub).2.1

end
end Frodo.Security.ClassicalSignedNoise

import SecurityProofs.AppendixC.NoiseOWSelectResult
import SecurityProofs.AppendixC.NoiseFullProfile
import SecurityProofs.Shared.NoiseComposition

/-! The classical Figures 7–8 IND-CCA reduction with the Table 3 noise change.
Each fresh tagged seed receives one independent matrix expansion; every user
and the adversary share it. Only newly allocated blocks enter the Rényi cost. -/
namespace Frodo.Security.ClassicalNoise
open OracleComp OracleSpec Games NoiseMixture NoiseComposition UChallengeGame USimulation
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false

abbrev Attack (p : Profile) (u : ℕ) := (Fin u → NoiseOWProfile.PK p) →
  OracleComp (NoiseTapeSelect.Src p u (NoiseOWProfile.Msg p) (NoiseOWProfile.Salt p)
    (NoiseOWProfile.CT p) (NoiseOWProfile.Msg p)) Bool

local instance bytesSampler (n : ℕ) : SelectableType (Frodo.Ietf.Bytes n) := STChallenge.finiteSampler _
local instance rangeSampler (p : Profile) (j : Unit ⊕ Unit) :
    SelectableType ((STU.Oracles (NoiseOWProfile.Msg p) (NoiseOWProfile.Salt p) (NoiseOWProfile.CT p)
      (NoiseOWProfile.Seed p) (NoiseOWProfile.Msg p)).range j) := by
  rcases j with ⟨⟩ | ⟨⟩ <;> exact bytesSampler _

def participant (A : Attack p u) (T : NoiseTape.Tables p) :=
  fun pk => NoiseOWSelectLaw.freezeSource T (A pk)

def gCost := Sum.elim UQueryExtraction.gCost (fun _ : AdaptiveNoise.Domain => 0)

private theorem frozen_budget {w : ((ℕ ⊕ (Unit ⊕ Unit)) ⊕ (Unit ⊕ Unit)) → ℕ}
    {q : ℕ} {A : Attack p u} (h : ∀ pub, Within (Sum.elim w (fun _ => 0)) (A pub) q)
    (T : NoiseTape.Tables p) (pub) : Within w (participant A T pub) q :=
  NoiseOWSelectLaw.source_budget T (A pub) w q (h pub)

theorem keygen_total (p : Profile) (h : Frodo.Ietf.Primitives) (T : NoiseTape.Tables p) :
    probFailure (NoiseOWProfile.base p h T).keygen = 0 := by
  have total (α : Type) [Fintype α] [Nonempty α] : probFailure (Games.uniform α) = 0 := by
    rw [Games.uniform, probFailure_uniformSelectFinset]
    simp [Finset.univ_nonempty.ne_empty]
  simp only [NoiseOWProfile.base, NoiseTape.base, NoiseOWProfile.model, NoiseOWProfile.coins,
    bind_assoc, pure_bind, probFailure_bind_eq_tsum, probFailure_pure, total, mul_zero, tsum_zero, add_zero]

/-- Average a concrete OW solver over a full secret table using its actual
lazy interpreter. This applies both before and after the distribution change. -/
private theorem average_solver (p : Profile) (L : PMF ℤ) (q : OracleComp (AdaptiveNoise.profileOracle p) Bool)
    (w : NoiseTape.Tables p → ℝ)
    (law : ∀ T, searchAdvantage (NoiseTape.fixed T q) = w T) :
    avg (NoiseFull.profileLaw p L) w =
      ((AdaptiveNoise.game (AdaptiveNoise.profileSeed p) (AdaptiveNoise.slots p.n) L q) (some true)).toReal := by
  have eq : w = fun T => searchAdvantage (NoiseTape.fixed T q) := funext fun t => (law t).symm
  rw [eq]
  exact NoiseFull.profile_win p L q

def coefficientFactor (p : Profile) (s : ℕ) (v : ℝ) :=
  factor (AdaptiveNoise.signedLaw p) (NoiseOWResult.target p) (NoiseOWGaussian.order p) s v

theorem selector_change {u : ℕ} [NeZero u] (p : Profile) (h : Frodo.Ietf.Primitives)
    (c qK qE qF qD : ℕ) (dummy : NoiseOWProfile.Msg p) (A : Attack p u)
    (hk : ∀ k, Within NoiseTapeSelect.keyCost (A k) qK) (he : ∀ k, Within NoiseTapeSelect.encCost (A k) qE)
    (hf : ∀ k, Within NoiseTapeSelect.fCost (A k) qF) (hd : ∀ k, Within NoiseTapeSelect.dCost (A k) qD) :
    let w := fun t => selectOW (NoiseOWProfile.base p h t) c dummy (participant A t)
    avg (NoiseFull.profileLaw p (AdaptiveNoise.signedLaw p)) w ≤
      coefficientFactor p (NoiseTapeSelect.count p u c qK qE qF qD)
        (avg (NoiseFull.profileLaw p (NoiseOWResult.target p)) w) := by
  intro w
  let prog := NoiseTape.rom (NoiseOWProfile.model p h) 1 c
    (NoiseTapeSelect.solver (NoiseOWProfile.model p h) c dummy A)
  have law (L : PMF ℤ) := average_solver p L prog w (fun t =>
    NoiseOWSelectLaw.figure6 t (NoiseOWProfile.model p h) c dummy A)
  rw [law, law]
  have sw := NoiseOWResult.selector_table3 p h c dummy A qK qE qF qD hk he hf hd
  dsimp only at sw
  rw [AdaptiveNoise.byteTree_eq] at sw
  exact sw

theorem pair_change (p : Profile) (h : Frodo.Ietf.Primitives) :
    let w := fun t => crossOW (S:=NoiseOWProfile.Salt p) (K:=NoiseOWProfile.Msg p) (NoiseOWProfile.base p h t)
    avg (NoiseFull.profileLaw p (AdaptiveNoise.signedLaw p)) w ≤
      coefficientFactor p (64*p.n+128) (avg (NoiseFull.profileLaw p (NoiseOWResult.target p)) w) := by
  intro w
  let prog := NoiseOWPair.whole (S:=NoiseOWProfile.Salt p) (NoiseOWProfile.model p h)
  have law (L : PMF ℤ) := average_solver p L prog w (fun t =>
    NoiseOWPair.figure6 (K:=NoiseOWProfile.Msg p) (NoiseOWProfile.model p h) t)
  rw [law,law]
  have sw := NoiseOWResult.pair_table3 p h
  dsimp only at sw
  rw [AdaptiveNoise.byteTree_eq] at sw
  exact sw

/-- Per-profile normalized KEM advantage in the ideal expansion model, with
two explicit query-sized noise substitutions and the corrected base IND tests.
The base terms are conditional on the same setup table used by the simulators. -/
theorem indCCA_to_gaussian_base {u : ℕ} [NeZero u] (p : Profile) (h : Frodo.Ietf.Primitives)
    (c qK qE qG qF qD mult : ℕ) (dummy : NoiseOWProfile.Msg p) (A : Attack p u)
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
    2*|((mixture old (fun t => cca (P t) c (participant A t))) (some true)).toReal-1/2| ≤
      (u:ℝ)*coefficientFactor p (NoiseTapeSelect.count p u c qK qE qF qD)
        (avg newLaw (fun t => min 1 (selectorBase (P t) (keygen_total p h t) c qG qF qD mult dummy (participant A t)))) +
      ((c*u*(u-1):ℕ):ℝ)*coefficientFactor p (64*p.n+128) (avg newLaw (fun t =>
        min 1 (pairBase (S:=NoiseOWProfile.Salt p) (P t) (keygen_total p h t) dummy))) +
      ((u*c:ℕ):ℝ)*avg old (fun t => (STSecret.oneKeyFailure (P t) (keygen_total p h t)).toReal) +
      (((u*e:ℕ):ℝ)/messages + Lemma4MultiUser.guessingTerm u c qD messages salts) := by
  intro P old newLaw e messages salts
  have qg := frozen_budget (w:=UQueryExtraction.gCost) hg
  have ef : NoiseTapeSelect.fCost = Sum.elim UQueryExtraction.fCost (fun _ => 0) := by funext i; cases i <;> rfl
  have ed : NoiseTapeSelect.dCost = Sum.elim UQueryExtraction.dCost (fun _ => 0) := by funext i; cases i <;> rfl
  have qf := frozen_budget (w:=UQueryExtraction.fCost) (A:=A) (q:=qF) (ef ▸ hf)
  have qd := frozen_budget (w:=UQueryExtraction.dCost) (A:=A) (q:=qD) (ed ▸ hd)
  apply (mixed_cca old P (keygen_total p h) c qF qD dummy (participant A) qf qd legal).trans
  apply add_le_add_left; apply add_le_add_left; apply add_le_add
  · apply mul_le_mul_of_nonneg_left _ (by positivity)
    apply (selector_change p h c qK qE qF qD dummy A hk he hf hd).trans
    apply factor_mono _ _ _ (NoiseOWGaussian.order_gt_one p) _ (tsum_nonneg (fun _ => mul_nonneg ENNReal.toReal_nonneg ENNReal.toReal_nonneg))
    have bl (t) := sel_le_base (P t) (keygen_total p h t) c qG qF qD mult dummy (participant A t) (qg t) (qf t) (qd t)
    exact avg_mono _ (fun t => ow_range (P t) _ _) (fun t =>
      ⟨le_min zero_le_one ((ow_range (K:=NoiseOWProfile.Msg p) (P t) _ _).1.trans (bl t)),min_le_left _ _⟩)
      (fun t => le_min (ow_range (K:=NoiseOWProfile.Msg p) (P t) _ _).2 (bl t))
  · apply mul_le_mul_of_nonneg_left _ (by positivity)
    apply (pair_change p h).trans
    apply factor_mono _ _ _ (NoiseOWGaussian.order_gt_one p) _ (tsum_nonneg (fun _ => mul_nonneg ENNReal.toReal_nonneg ENNReal.toReal_nonneg))
    have bl (t) := pair_le_base (S:=NoiseOWProfile.Salt p) (K:=NoiseOWProfile.Msg p) (P t) (keygen_total p h t) dummy
    exact avg_mono _ (fun t => ow_range (P t) _ _) (fun t =>
      ⟨le_min zero_le_one ((ow_range (K:=NoiseOWProfile.Msg p) (P t) _ _).1.trans (bl t)),min_le_left _ _⟩)
      (fun t => le_min (ow_range (K:=NoiseOWProfile.Msg p) (P t) _ _).2 (bl t))

end
end Frodo.Security.ClassicalNoise

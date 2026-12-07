import SecurityProofs.Figure5.Prefix
import SecurityProofs.Figure5.ProfileMixture

/-! One honest challenge with a two-stage Figure 4 participant, including
adaptive public G₂ and F calls on both sides of the challenge. -/
namespace Frodo.Security.Figure5Prefix
open Games OracleSpec OracleComp Figure5Public Figure5Split USimulation
open scoped Classical ENNReal
noncomputable section
variable {PK SK C S M Z D R K SS X : Type}
  [DecidableEq M] [DecidableEq C] [DecidableEq S] [DecidableEq SS]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [Fintype Z] [Nonempty Z]
  [Fintype D] [Nonempty D] [SelectableType D] [Fintype R] [Nonempty R] [SelectableType R]
  [Fintype K] [Nonempty K] [SelectableType K] [Fintype SS] [Nonempty SS] [SelectableType SS]
  [SelectableType (R × K)]

/-- Both budgets range over the entire transcript. The participant may pass
its full public prefix transcript to the continuation after the challenge. -/
theorem to_indCPA (P : ExplicitPKE PK SK C M R) (total : probFailure P.keygen = 0)
    (w : Wire PK C M S D K Z) (inj : Function.Injective w.key)
    (decode : Bits → Option M) (left : ∀ m, decode (w.msg m) = some m) (dummy : M)
    (pre : Prefix PK R K SS X) (post : Suffix PK C S R K SS X) (qG qF : ℕ)
    (hg : ∀ pk ct z, Within Figure5Reveal.gCost (delayed pre post pk ct z) qG)
    (hf : ∀ pk ct z, Within cost (delayed pre post pk ct z) qF)
    (ok : probFailure (runROM (indCCA (saltedFO P w) 1 1 (original pre post))) = 0) :
    let B := Figure5RevealList.attack w decode (delayed pre post)
    indAdvantage (runROM (indCCA (saltedFO P w) 1 1 (original pre post))) ok ≤
      indAdvantage (runROM (indCPA (STBaseIND.plain (STU.ofFrodo P)) 1 1
        (Figure5RevealListIND.adversary dummy qG B))) (Figure5RevealListIND.complete P total dummy qG B) +
        (qG:ℝ) / Fintype.card M + (qF:ℝ) / Fintype.card K := by
  have eq := game_law P w pre post
  have legal : probFailure (runROM (indCCA (saltedFO P w) 1 1 (participant (delayed pre post)))) = 0 :=
    (congrArg (fun pm => pm none) eq).symm.trans ok
  have adv : indAdvantage (runROM (indCCA (saltedFO P w) 1 1 (original pre post))) ok =
      indAdvantage _ legal := by
    simp only [Games.indAdvantage_eq]; unfold probOutput; rw [eq]
  exact adv.le.trans (Figure5RevealList.indCCA_to_indCPA P total w inj decode left dummy _ qG qF hg hf legal)

end
end Frodo.Security.Figure5Prefix

namespace Frodo.Security.Figure5Profile
open Frodo Frodo.Ietf OracleComp OracleSpec Games USimulation Figure5Wire
open Frodo.KEM (Profile)
open Figure5Prefix
open scoped Classical ENNReal
noncomputable section
attribute [local instance] bytesSampler

/-- Each query made before or after the challenge counts toward the same
G₂ or F budget. This specializes the coefficient-one reduction to every
FrodoKEM profile. -/
theorem before_after_list_base {X : Type} (p : Profile) (h : Primitives)
    (pre : Prefix (Pub p) (Seed p) (Field p) (Field p) X) (post : X → PublicObserver p)
    (qG qF : ℕ)
    (hg : ∀ pk ct z, Within Figure5Reveal.gCost (delayed pre post pk ct z) qG)
    (hf : ∀ pk ct z, Within Figure5Split.cost (delayed pre post pk ct z) qF)
    (ok : probFailure (runROM (indCCA (saltedFO (pke p h) (wire p)) 1 1 (original pre post))) = 0) :
    indAdvantage (runROM (indCCA (saltedFO (pke p h) (wire p)) 1 1 (original pre post))) ok ≤
      listBaseAdv qG p h (delayed pre post) + ((qG:ℝ)+qF)/(2:ℝ)^(8*p.secBytes) := by
  have eq := game_law (pke p h) (wire p) pre post
  have legal : probFailure (runROM (indCCA (saltedFO (pke p h) (wire p)) 1 1
      (Figure5Public.participant (delayed pre post)))) = 0 :=
    (congrArg (fun pm => pm none) eq).symm.trans ok
  have adv : indAdvantage (runROM (indCCA (saltedFO (pke p h) (wire p)) 1 1 (original pre post))) ok =
      indAdvantage _ legal := by
    simp only [Games.indAdvantage_eq]; unfold probOutput; rw [eq]
  exact adv.le.trans (challenge_public_to_list_base p h _ qG qF hg hf legal)

private abbrev oracles (p : Profile) := hashSpec (Field p) (Seed p) (Field p) (Field p)
local instance prefixRangeFinite (p : Profile) (i : HashIndex) : Fintype ((oracles p).range i) := by
  cases i <;> dsimp [oracles,hashSpec,OracleSpec.range] <;> infer_instance
local instance prefixRangeNonempty (p : Profile) (i : HashIndex) : Nonempty ((oracles p).range i) := by
  cases i <;> dsimp [oracles,hashSpec,OracleSpec.range] <;> infer_instance

/-- The actual two-stage participant can first privately select its
strategy using an arbitrary finite random tape. A single fixed
list distinguisher suffices to bound this participant's advantage. -/
theorem before_after_private_list_base {Θ X : Type} [Fintype Θ] [Nonempty Θ]
    (p : Profile) (h : Primitives) (d : ProbComp Θ) (hd : probFailure d = 0)
    (pre : Θ → Prefix (Pub p) (Seed p) (Field p) (Field p) X)
    (post : Θ → X → PublicObserver p) (qG qF : ℕ)
    (hg : ∀ t pk ct z, Within Figure5Reveal.gCost (delayed (pre t) (post t) pk ct z) qG)
    (hf : ∀ t pk ct z, Within Figure5Split.cost (delayed (pre t) (post t) pk ct z) qF)
    (ok : ∀ t, probFailure (runROM (indCCA (saltedFO (pke p h) (wire p)) 1 1 (original (pre t) (post t)))) = 0) :
    let P := saltedFO (pke p h) (wire p)
    let family := fun t => original (D:=Field p) (pre t) (post t)
    ∃ t, indAdvantage (runROM (indCCA P 1 1 (Figure5Mixture.mix d family)))
      (Figure5Mixture.legal P 1 1 d hd family ok) ≤
        listBaseAdv qG p h (delayed (pre t) (post t)) + ((qG:ℝ)+qF)/(2:ℝ)^(8*p.secBytes) := by
  intro P family
  let base := fun t => listBaseAdv qG p h (delayed (pre t) (post t))
  let eps := ((qG:ℝ)+qF)/(2:ℝ)^(8*p.secBytes)
  obtain ⟨t,ht⟩ := AdvantageMixture.exists_ge_expect d hd base
  refine ⟨t,(Figure5Mixture.advantage P 1 1 d hd family ok).trans ?_⟩
  apply le_trans _ (add_le_add_left ht eps)
  rw [← AdvantageMixture.expect_add_const _ hd]
  apply Finset.sum_le_sum; intro i _
  exact mul_le_mul_of_nonneg_left
    (before_after_list_base p h (pre i) (post i) qG qF (hg i) (hf i) (ok i)) ENNReal.toReal_nonneg

end
end Frodo.Security.Figure5Profile

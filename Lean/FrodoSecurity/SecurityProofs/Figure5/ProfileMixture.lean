import SecurityProofs.Figure5.ProfilePublic
import SecurityProofs.Shared.AdvantageMixture

/-! Real private randomness for a Figure 4 participant that chooses a
post-challenge observer from a family of legal observers. -/
namespace Frodo.Security.Figure5Mixture
open Games OracleComp OracleSpec
open scoped Classical ENNReal
noncomputable section
variable {I J PK SK C K X Y Z Θ : Type} {H : OracleSpec I} {G : OracleSpec J}

private def randomTape (d : ProbComp Θ) : OracleComp (PublicOracles H ++ₒ G) Θ :=
  simulateQ ⟨fun | query n t => OracleComp.lift (query (spec:=PublicOracles H ++ₒ G) (.inl (.inl n)) t)⟩ d

/-- The participant privately samples its strategy index. Its public and
game queries are then exactly those of the indexed participant. -/
def mix (d : ProbComp Θ) (A : Θ → X → OracleComp (PublicOracles H ++ₒ G) Y)
    (pub : X) : OracleComp (PublicOracles H ++ₒ G) Y :=
  randomTape d >>= fun t => A t pub

private theorem play_mix (handle : QueryImpl G (Handler H Z)) (d : ProbComp Θ)
    (A : Θ → X → OracleComp (PublicOracles H ++ₒ G) Y) (x : X) (s : Z) :
    play handle (mix d A x) s = ((liftM d : PublicComp H Θ) >>= fun t => play handle (A t x) s) := by
  induction d using OracleComp.inductionOn with
  | pure t =>
    rw [mix, show randomTape (H:=H) (G:=G) (pure t) = pure t from simulateQ_pure _ t,
      pure_bind, show (liftM (pure t : ProbComp Θ) : PublicComp H Θ) = pure t from liftComp_pure _ _,
      pure_bind]
  | failure =>
    rw [mix, show randomTape (H:=H) (G:=G) (failure : ProbComp Θ) = failure from simulateQ_failure _,
      failure_bind, show (liftM (failure : ProbComp Θ) : PublicComp H Θ) = failure from liftComp_failure _,
      failure_bind]
    simp [play, StateT.run_failure', StateT.run_failure]
  | query_bind n w k ih =>
    change play handle ((OracleComp.lift (query (spec:=PublicOracles H ++ₒ G) (.inl (.inl n)) w) >>=
      fun v => randomTape (k v)) >>= _) s = _
    rw [bind_assoc]
    unfold play
    erw [simulateQ_query_bind,StateT.run_bind]
    change (((liftM (query (spec:=PublicOracles H) (.inl n) w) : PublicComp H _) >>= fun v => pure (v,s)) >>= _) = _
    simp only [bind_assoc,pure_bind,monadLift_bind]
    exact congrArg (fun f => OracleComp.lift (query (spec:=PublicOracles H) (.inl n) w) >>= f) (funext ih)

private theorem swap_three (x : ProbComp X) (y : ProbComp Y) (d : ProbComp Θ)
    (f : X → Y → Θ → ProbComp Z) (v : Z) :
    probOutput (x >>= fun a => y >>= fun b => d >>= f a b) v =
      probOutput (d >>= fun t => x >>= fun a => y >>= fun b => f a b t) v := by
  let pre := x >>= fun a => y >>= fun b => (pure (a,b) : ProbComp _)
  have h := STChance.output_comm pre d (fun ab t => f ab.1 ab.2 t) v
  simpa only [pre,bind_assoc,pure_bind] using h

variable [Fintype I] [DecidableEq I] [H.DecidableEq] [∀ i, Fintype (H.range i)]
  [∀ i, Nonempty (H.range i)] [∀ i, SelectableType (H.range i)]
  [DecidableEq C] [Fintype K] [Nonempty K]

/-- Sampling the index inside the actual Figure 4 participant has the full
output distribution of selecting one of the closed games before execution. -/
theorem game_law (P : KEM H PK SK C K) (u cap : ℕ) (d : ProbComp Θ)
    (A : Θ → (Fin u → PK) → OracleComp (PublicOracles H ++ₒ ccaSpec u C K) Bool) :
    (evalDist (runROM (indCCA P u cap (mix d A)))).run =
      (evalDist (d >>= fun t => runROM (indCCA P u cap (A t)))).run := by
  rw [← Figure5Public.closed_coin d]
  apply ROMExt.runROM_congr; intro T
  apply evalDist_ext_probEvent; intro out
  simp only [indCCA,indCCAFixed,play_mix,JointROM.fixed,simulateQ_bind,Function.comp_def,
    UChallengeGame.unif_forward,simulateQ_pure,bind_assoc]
  apply swap_three

theorem legal (P : KEM H PK SK C K) (u cap : ℕ) (d : ProbComp Θ) (hd : probFailure d = 0)
    (A : Θ → (Fin u → PK) → OracleComp (PublicOracles H ++ₒ ccaSpec u C K) Bool)
    (ok : ∀ t, probFailure (runROM (indCCA P u cap (A t))) = 0) :
    probFailure (runROM (indCCA P u cap (mix d A))) = 0 :=
  (congrArg (fun law => law none) (game_law P u cap d A)).trans (AdvantageMixture.total d hd _ ok)

theorem advantage [Fintype Θ] (P : KEM H PK SK C K) (u cap : ℕ) (d : ProbComp Θ) (hd : probFailure d = 0)
    (A : Θ → (Fin u → PK) → OracleComp (PublicOracles H ++ₒ ccaSpec u C K) Bool)
    (ok : ∀ t, probFailure (runROM (indCCA P u cap (A t))) = 0) :
    indAdvantage (runROM (indCCA P u cap (mix d A))) (legal P u cap d hd A ok) ≤
      UCCAAverage.expect d (fun t => indAdvantage (runROM (indCCA P u cap (A t))) (ok t)) := by
  have pr := congrArg (fun law => law (some true)) (game_law P u cap d A)
  simp only [Games.indAdvantage_eq]
  change probOutput _ true = probOutput _ true at pr
  rw [pr]
  simpa only [Games.indAdvantage_eq] using
    AdvantageMixture.bound d hd (fun t => runROM (indCCA P u cap (A t))) ok

end
end Frodo.Security.Figure5Mixture

namespace Frodo.Security.Figure5Profile
open Frodo Frodo.Ietf OracleComp OracleSpec Games USimulation Figure5Mixture
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] bytesSampler

private abbrev raw (p : Profile) := hashSpec (Field p) (Seed p) (Field p) (Field p)
local instance mixtureRangeFinite (p : Profile) (i : HashIndex) : Fintype ((raw p).range i) := by
  cases i <;> dsimp [raw,hashSpec,OracleSpec.range] <;> infer_instance
local instance mixtureRangeNonempty (p : Profile) (i : HashIndex) : Nonempty ((raw p).range i) := by
  cases i <;> dsimp [raw,hashSpec,OracleSpec.range] <;> infer_instance

/-- A private, independent finite classical random tape chooses the
post-challenge G₂/F observer. The base term averages the advantages of
the corresponding explicit Figure 3 list distinguishers. -/
theorem challenge_private_list_base {Θ : Type} [Fintype Θ] (p : Profile) (h : Primitives)
    (d : ProbComp Θ) (hd : probFailure d = 0) (A : Θ → PublicObserver p) (qG qF : ℕ)
    (hg : ∀ t pk ct z, Within Figure5Reveal.gCost (A t pk ct z) qG)
    (hf : ∀ t pk ct z, Within Figure5Split.cost (A t pk ct z) qF)
    (ok : ∀ t, probFailure (runROM (indCCA (saltedFO (pke p h) (wire p)) 1 1 (Figure5Public.participant (A t)))) = 0) :
    let P := saltedFO (pke p h) (wire p)
    let family := fun t => Figure5Public.participant (D:=Field p) (A t)
    indAdvantage (runROM (indCCA P 1 1 (mix d family))) (legal P 1 1 d hd family ok) ≤
      UCCAAverage.expect d (fun t => listBaseAdv qG p h (A t)) + ((qG:ℝ)+qF)/(2:ℝ)^(8*p.secBytes) := by
  intro P family
  apply (Figure5Mixture.advantage P 1 1 d hd family ok).trans
  rw [← AdvantageMixture.expect_add_const _ hd]
  apply Finset.sum_le_sum; intro t _
  exact mul_le_mul_of_nonneg_left (challenge_public_to_list_base p h (A t) qG qF (hg t) (hf t) (ok t))
    ENNReal.toReal_nonneg

/-- One fixed Figure 3 list distinguisher attains at least the average
base advantage of the privately sampled family. -/
theorem exists_fixed_list_base {Θ : Type} [Fintype Θ] [Nonempty Θ] (p : Profile) (h : Primitives)
    (d : ProbComp Θ) (hd : probFailure d = 0) (A : Θ → PublicObserver p) (qG qF : ℕ)
    (hg : ∀ t pk ct z, Within Figure5Reveal.gCost (A t pk ct z) qG)
    (hf : ∀ t pk ct z, Within Figure5Split.cost (A t pk ct z) qF)
    (ok : ∀ t, probFailure (runROM (indCCA (saltedFO (pke p h) (wire p)) 1 1 (Figure5Public.participant (A t)))) = 0) :
    let P := saltedFO (pke p h) (wire p)
    let family := fun t => Figure5Public.participant (D:=Field p) (A t)
    ∃ t, indAdvantage (runROM (indCCA P 1 1 (mix d family))) (legal P 1 1 d hd family ok) ≤
      listBaseAdv qG p h (A t) + ((qG:ℝ)+qF)/(2:ℝ)^(8*p.secBytes) := by
  obtain ⟨t,ht⟩ := AdvantageMixture.exists_ge_expect d hd (fun i => listBaseAdv qG p h (A i))
  exact ⟨t,(challenge_private_list_base p h d hd A qG qF hg hf ok).trans (add_le_add_left ht _)⟩

end
end Frodo.Security.Figure5Profile

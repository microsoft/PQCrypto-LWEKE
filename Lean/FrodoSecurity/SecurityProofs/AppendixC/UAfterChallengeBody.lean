import SecurityProofs.AppendixC.UAfterChallengeProgram
import SecurityProofs.AppendixC.UChallengeGame
import SecurityProofs.AppendixC.UAfterChallengeSolver

/-! The recovery algorithm samples its row table and the independently supplied
challenge key with private coins. This connects the table-average probability
and per-path costs to a single executable Figure 6 participant. -/
namespace Frodo.Security.UAfterChallenge
open Games OracleSpec OracleComp DeferredSampling USimulation UAfterChallengeSolver
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false

variable {PK C M K α : Type} [DecidableEq M] [DecidableEq C]
  [Fintype M] [Fintype C] [Fintype K] [Nonempty K]

def body (A : Attack PK M C K) (pk : PK) (ct : C) : Checks M C (Option M) := do
  let z ← liftM (Games.uniform K)
  let T ← liftM (Games.uniform (Table M C K))
  extract T ct (A pk ct z)

/-- The first valid challenge guess has precisely the probability computed by
the table proof. The chosen dummy on a miss can only improve OW success. -/
theorem body_score (A : Attack PK M C K) (pk : PK) (ct : C) (dec : C → Option M) (m : M) :
    mean (fun z => mean (fun T => score dec T ct (A pk ct z) m)) =
      (probOutput (UAfterChallengeSolver.eval dec (body A pk ct)) (some m)).toReal := by
  letI := STChallenge.finiteSampler K
  letI := STChallenge.finiteSampler (Table M C K)
  let f := fun a : M × C => decide (dec a.2 = some a.1)
  have coinBind {X Y : Type} (d : ProbComp X) (k : X → Checks M C Y) :
      UChallenge.fixed f ((liftM d : Checks M C X) >>= k) =
      (d >>= fun x => UChallenge.fixed f (k x)) := by
    unfold UChallenge.fixed
    rw [simulateQ_bind,UChallengeGame.unif_forward]
    rfl
  unfold UAfterChallengeSolver.eval body
  change _ = (probOutput (UChallenge.fixed f _) (some m)).toReal
  rw [coinBind]
  simp_rw [coinBind]
  change _ = (probOutput (($ᵗ K) >>= fun z => ($ᵗ (Table M C K)) >>= fun T =>
    UChallenge.fixed f (extract T ct (A pk ct z))) (some m)).toReal
  rw [uniform_then]
  simp_rw [uniform_then]
  rfl

private theorem coins_free (d : ProbComp α) : Within UAfterChallengeSolver.checkCost
    (liftM d : Checks M C α) 0 := by
  induction d using OracleComp.inductionOn with
  | pure | failure => trivial
  | query_bind j x k ih => exact ⟨Nat.zero_le _,ih⟩

omit [Fintype M] [Fintype C] [Fintype K] [Nonempty K] in
theorem extract_budget (T : Table M C K) (ct : C) (p : OracleComp (Post M C K) α)
    (q : ℕ) (hp : Within hashCost p q) :
    Within UAfterChallengeSolver.checkCost (extract T ct p) q := by
  induction p using OracleComp.inductionOn generalizing q with
  | pure | failure => trivial
  | query_bind i x k ih =>
    obtain ⟨hc,hk⟩ := hp
    rcases i with n | (⟨⟩|⟨⟩)
    · exact ⟨Nat.zero_le _,fun y => ih y _ (hk y)⟩
    · rcases x with ⟨m,c⟩
      refine ⟨hc,fun ok => ?_⟩
      change Within _ (if ok && decide (c = ct) then _ else _) _
      split
      · trivial
      · exact ih _ _ (hk _)
    · exact ih _ _ (hk _)

/-- Private table sampling, simulated decapsulations and rejected challenge
ciphertexts consume no PCO calls. Every public hash query costs at most one. -/
theorem body_budget (A : Attack PK M C K) (pk : PK) (ct : C) (q : ℕ)
    (h : ∀ z, Within hashCost (A pk ct z) q) :
    Within UAfterChallengeSolver.checkCost (body A pk ct) q := by
  unfold body
  simpa only [Nat.zero_add] using Within.bind (coins_free (Games.uniform K)) (m:=q) (fun z => by
    simpa only [Nat.zero_add] using Within.bind (coins_free (Games.uniform (Table M C K))) (m:=q)
      (fun T => extract_budget T ct (A pk ct z) q (h z)))

end
end Frodo.Security.UAfterChallenge

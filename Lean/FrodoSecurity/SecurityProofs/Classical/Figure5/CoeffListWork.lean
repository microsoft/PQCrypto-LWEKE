import SecurityProofs.Classical.Figure5.CoeffRecovery

/-! The ordinary IND tester issues a single left-or-right request and pays
exactly the list program's pathwise upper bound for coefficient reads. -/
namespace Frodo.Security.Figure5CoeffRecovery
open Frodo Games OracleSpec OracleComp Figure5Profile USimulation AdaptiveNoise
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5Profile.bytesSampler

open private coinsIND runList from SecurityProofs.Figure5.CoeffRecoveryInterface

/-- A left-or-right query costs `lr`; a requested key or encryption row
costs `k` or `e`, respectively. The tester's private coins cost zero. -/
def testerCost (k e lr : ℕ) : ((ℕ ⊕ Unit) ⊕ Unit) ⊕ Domain → ℕ
  | .inr .key => k
  | .inr .enc => e
  | .inl (.inr ()) => lr
  | .inl (.inl _) => 0

private theorem coins_budget (p : Profile) (q : ProbComp X) (k e lr : ℕ) :
    Within (testerCost k e lr) (coinsIND p q) 0 := by
  induction q using OracleComp.inductionOn with
  | pure | failure => trivial
  | query_bind i x f ih => exact ⟨le_rfl, ih⟩

private theorem runList_budget (p : Profile) (dummy : X) (q : OracleComp (profileOracle p) X) (k e lr n : ℕ)
    (h : Within (NoiseTape.weight k e) q n) :
    Within (testerCost k e lr) (runList p dummy q) n := by
  induction q using OracleComp.inductionOn generalizing n with
  | pure | failure => trivial
  | query_bind i x f ih =>
    obtain ⟨b, t⟩ := h
    rcases i with (⟨⟩|⟨⟩)|a <;> exact ⟨b, fun v => ih v _ (t v)⟩

theorem tester_budget (p : Profile) (g : ℕ) (B : ListProg p) (pub : Fin 1 → Pub p) (k e lr n : ℕ)
    (h : ∀ body, Within (NoiseTape.weight k e) (B (pub 0) body) n) :
    Within (testerCost k e lr) (tester p g B pub) (lr+n) := by
  unfold tester
  apply (Within.bind (coins_budget p _ k e lr) (m:=lr+n) (fun _ => ?_)).mono (by omega)
  refine ⟨Nat.le_add_right lr n, fun ct => ?_⟩
  exact (Within.bind (runList_budget p [] _ k e lr n (h ct))
    (m:=0) (fun _ => by trivial)).mono (by change n+0 ≤ lr+n-lr; omega)

theorem tester_one_challenge (p : Profile) (g : ℕ) (B : ListProg p) (pub : Fin 1 → Pub p) :
    Within (testerCost 0 0 1) (tester p g B pub) 1 := by
  apply tester_budget p g B pub 0 0 1 0
  intro body
  generalize B (pub 0) body = q
  induction q using OracleComp.inductionOn with
  | pure | failure => trivial
  | query_bind i x f ih =>
    rcases i with (⟨⟩|⟨⟩)|a <;> exact ⟨le_rfl, ih⟩

end
end Frodo.Security.Figure5CoeffRecovery

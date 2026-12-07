import SecurityProofs.Quantum.MultiTesterAverage
import SecurityProofs.Quantum.MultiWin

/-! Sample a uniformly random attacked receiver and challenge index inside
the guess of the ordinary PKE tester. The dummy PKE branch bounds the cost
of averaging the per-slot signed advantages. -/
namespace Frodo.Security.QuantumMultiSecurity
open Frodo Figure5Profile Figure5QuantumCPA Figure5MeasuredCCA Figure5MixtureSecurity
open QuantumMultiSource QuantumMultiCoins QuantumPuncture SHAKEMatrix Figure5Expansion QuantumAdaptiveLoose
open QuantumMultiBudget USimulation
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance 2000] Figure5MeasuredCCA.deriveEq
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
set_option linter.unusedSectionVars false
set_option maxHeartbeats 350000
set_option maxRecDepth 6500
variable {p : Profile} {u cap : ℕ} {Z : Type} [Fintype Z] [LinearOrder (Derive p)]
open private Figure5MeasuredCCA.Loose.Context.branch_eq from SecurityProofs.Quantum.Figure5.AdaptiveLoosePrivateCoins
open private QuantumAdaptiveLoose.expected from SecurityProofs.Quantum.AdaptiveLoosePKE

private theorem avg_le {I : Type} [Fintype I] (μ : PMF I) {f : I→ℝ} {c : ℝ} (h : ∀i,f i≤c) :
    mean μ f≤c := (mean_mono μ fun i _=> h i).trans_eq (const_mean ..)

theorem dummy_score {E : Type} [Fintype E] (base : Ietf.Primitives) (μ : PMF E) (A : Loose.Context.StrategyFamily p E Z)
    (B : QROM.Budget) (cap : ∀e T,boundedStrategy (A e T) B) :
    score base (Loose.Context.privateTester base μ A) false ≤ blindLoss p (B.q+B.qF) := by
  change Hybrid.win (Loose.Context.privateBranch base μ A false)≤_
  rw [Figure5MeasuredCCA.Loose.Context.branch_eq,QuantumAdaptiveLoose.expected]
  apply avg_le;intro t
  apply avg_le;intro fb
  exact dummy _ _ _ _ (Prefix.family_cap _ _ B (cap t.1 t.2) fb)

def randomTester (base : Ietf.Primitives) (ψ : (Fin u → Pub p) → State Z) (unit : ∀pks,‖ψ pks‖=1)
    (A : Controller p Z u) (cap : ℕ) : Tester p :=
  if ok : Nonempty (Fin u × Fin cap) then
    letI := ok
    mixed (flat (Fin u × Fin cap)) (fun i => chooseTester base ψ unit A (some i))
  else chooseTester (cap:=cap) base ψ unit A none

private theorem sum_flat (f : Fin u × Fin cap → ℝ) [Nonempty (Fin u × Fin cap)] :
    (∑j : Fin u, ∑s : Fin cap,f (j,s)) = (u:ℝ)*cap*mean (flat (Fin u × Fin cap)) f := by
  rw [mean_flat_sum,←Fintype.sum_prod_type]
  have hu : 0<(Fintype.card (Fin u × Fin cap):ℝ) := by exact_mod_cast Fintype.card_pos
  simp only [Fintype.card_prod,Fintype.card_fin,Nat.cast_mul] at hu ⊢
  have hu0 : (u : ℝ) ≠ 0 := fun e => hu.ne' (by simp [e])
  have hc0 : (cap : ℝ) ≠ 0 := fun e => hu.ne' (by simp [e])
  field_simp [hu0, hc0] <;> ring

/-- One explicitly sampled ordinary PKE tester for the full multi-user
controller. It can choose the slot after receiving the challenge ciphertext.
The extra 2β pays for averaging signed PKE advantages. -/
theorem random_tester_bound (base : Ietf.Primitives) (ψ : (Fin u → Pub p) → State Z) (unit : ∀pks,‖ψ pks‖=1)
    (A : Controller p Z u) (cap q qD : ℕ) (calls : ∀view,Within slotWeight (A view) q)
    (decaps : ∀view,Within Figure5UserBudget.countDecaps (A view) qD) :
    let B := queryBudget p q qD u cap
    let β := blindLoss p (B.q+B.qF)
    |multiGame base ψ A cap false-multiGame base ψ A cap true| ≤
      (u:ℝ)*cap*Loose.Context.bound p B (testerAdv base (randomTester base ψ unit A cap)+2*β) := by
  intro B β
  have h := multi_security_queries base ψ unit A cap q qD calls decaps
  by_cases ok : Nonempty (Fin u × Fin cap)
  · letI := ok
    let I := Fin u × Fin cap
    let D := fun i : I => chooseTester base ψ unit A (some i)
    let μ := flat I
    let ε := fun i => testerAdv base (D i)
    have signed := mean_advantage base μ D β (fun _ _ => rfl) (fun i =>
      dummy_score base (flat (OtherCoins p i.1)) (participant base ψ unit A i.1 i.2) B
        (participant_budget base ψ unit A i.1 i.2 q qD calls decaps))
    have jensen := mean_bound (p:=p) μ B ε (fun i => mul_nonneg (by norm_num) (abs_nonneg _))
    change _ ≤ ∑j : Fin u,∑s : Fin cap,Loose.Context.bound p B (ε (j,s)) at h
    rw [sum_flat (fun i => Loose.Context.bound p B (ε i))] at h
    rw [randomTester,dif_pos ok]
    exact h.trans (mul_le_mul_of_nonneg_left (jensen.trans (bound_mono _ _ signed)) (by positivity))
  · have z : u=0 ∨ cap=0 := by
      by_contra! hz
      exact ok ⟨⟨0,Nat.pos_of_ne_zero hz.1⟩,⟨0,Nat.pos_of_ne_zero hz.2⟩⟩
    rcases z with rfl|rfl <;> simpa using h

theorem fair_random_tester (base : Ietf.Primitives) (ψ : (Fin u → Pub p) → State Z) (unit : ∀pks,‖ψ pks‖=1)
    (A : Controller p Z u) (cap q qD : ℕ) (calls : ∀view,Within slotWeight (A view) q)
    (decaps : ∀view,Within Figure5UserBudget.countDecaps (A view) qD)
    (admissible : successful base ψ A cap false=1) :
    let B := queryBudget p q qD u cap
    let β := blindLoss p (B.q+B.qF)
    2*|fairWin base ψ A cap-1/2| ≤
      (u:ℝ)*cap*Loose.Context.bound p B (testerAdv base (randomTester base ψ unit A cap)+2*β) :=
  (normalized base ψ A cap admissible).le.trans (random_tester_bound base ψ unit A cap q qD calls decaps)

theorem completed_random_tester (base : Ietf.Primitives) (ψ : (Fin u → Pub p) → State Z) (unit : ∀pks,‖ψ pks‖=1)
    (A : Controller p Z u) (cap q qD : ℕ) (calls : ∀view,Within slotWeight (A view) q)
    (decaps : ∀view,Within Figure5UserBudget.countDecaps (A view) qD) :
    let B := queryBudget p q qD u cap
    let β := blindLoss p (B.q+B.qF)
    2*|completedWin base ψ A cap-1/2| ≤
      (u:ℝ)*cap*Loose.Context.bound p B (testerAdv base (randomTester base ψ unit A cap)+2*β) :=
  (completed_normalized base ψ A cap).le.trans (random_tester_bound base ψ unit A cap q qD calls decaps)

end
end Frodo.Security.QuantumMultiSecurity

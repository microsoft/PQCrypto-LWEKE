import SecurityProofs.GHSFrodo.Monitor
import SecurityProofs.Shared.DeferredSampling

/-! A single public schedule for every value of the shared table. -/
namespace Frodo.Security.GHSFrodo
open QuantumPuncture Rewind GHS5 Figure5MixtureSecurity
open private event_online from SecurityProofs.GHSFrodo.Monitor
open private CPA.height CPA.passes from SecurityProofs.Quantum.GHS5.Schedule
open scoped Classical
noncomputable section
set_option maxHeartbeats 400000
set_option synthInstance.maxSize 4500
set_option maxRecDepth 5000
set_option linter.unusedSectionVars false

variable {PK SK M R C S K Z X : Type} {u c : ℕ}
  [Fintype R] [Nonempty R] [Fintype M] [Nonempty M] [Fintype PK]
  [Fintype S] [Fintype Z] [LinearOrder (PK × M × S)]
  [Fintype SK] [Fintype C] [Fintype K] [Nonempty S] [Nonempty K]
  [NeZero u] [NeZero c] [Nonempty PK] [Nonempty C] [Nonempty Z] [Fintype X]

/-- The padding count is public. It maximizes the height over all
tables and public keys, and is independent of the sampled table. -/
def familySchedule (A : X → Adversary u c PK M R C S K Z) (g h D : ℕ) :=
  let ht := fun x : X × (Fin u → PK) => CPA.height ((A x.1).screen.toCPA.plan x.2)
  CPA.schedule (Finset.univ.sup ht) (g+(h+D))

theorem common_event (P : X → STU.Base PK SK C M R) (A : X → Adversary u c PK M R C S K Z)
    (g h D : ℕ) (cap : ∀ t, (A t).Bounded g h D)
    (fit : u*c ≤ Fintype.card M * Fintype.card S) (large : 4 ≤ Fintype.card R) :
    let ps := familySchedule A g h D
    ∀ t,
      (∀ pk, ((Compile.online (P t).enc (A t).screen.toCPA ps).circuit pk).queries = 2*(g+h+D)) ∧
      ∀ (keys : PMF (Keys u PK SK)) (z : R)
      (δ ε : ℝ) (_ : mean keys (worst (P t)) ≤ δ) (_ : 0 ≤ ε) (_ : ε ≤ 1)
      (_ : SpreadOn (P t) keys ε) (L : ℕ) (pos : 0 < L) (_ : 4*(g+h+D) ≤ L^2),
      cca (P t) keys z (A t) false ≤
        eventCost (P t).enc (keys.map pub) (A t).screen.toCPA ps (g+h+D) L pos +
        failurePrice g D δ ε (tau u c S) + jointPrice ε g D (tau u c S) + collision keys / 2 := by
  let B := fun t => (A t).screen.toCPA
  let ht := fun x : X × (Fin u → PK) => CPA.height ((B x.1).plan x.2)
  let k := Finset.univ.sup ht
  let ps := CPA.schedule k (g+(h+D))
  dsimp only
  intro t
  have room (pk : Fin u → PK) : CPA.height ((B t).plan pk) ≤ k :=
    Finset.le_sup (f := ht) (Finset.mem_univ (t,pk))
  have cb := (A t).screen.toCPA_bounded g h D ((A t).screen_bounded (cap t))
  have fits (pk : Fin u → PK) : CPA.Fits ps ((B t).plan pk) :=
    CPA.passes pk k ((B t).plan pk) [] Finset.univ g (h+D) D k (cb pk) (room pk) le_rfl
  have counts (pk : Slot u c → PK) := Compile.online_counts (P t).enc (B t) ps pk
  simp only [show ps.count .oracle = g+h+D by simp only [ps, CPA.schedule_count, Nat.add_assoc]] at counts
  refine ⟨fun pk => (counts pk).1,?_⟩
  intro keys z δ ε avg lo hi spread L pos size
  have same := advantage_eq (B t) (Compile.online (P t).enc (B t) ps) keys z
    (fun pk => Compile.online_trial (P t).enc (B t) g (h+D) D cb ps pk (fits pk) z)
  have bound : cpa (P t).enc keys z (B t) ≤
      eventCost (P t).enc (keys.map pub) (B t) ps (g+h+D) L pos := by
    rw [same]
    exact event_online (Compile.online (P t).enc (B t) ps) (keys.map pub) z
      (g+h+D) (2*(g+h+D)) L pos (by omega)
      (fun pk => (counts pk).1.le) (fun pk => (counts pk).2.le) fit large
  exact (theorem5_correctness_user (P t) keys z (A t) g h D (cap t) δ ε avg lo hi spread).trans
    (add_le_add (add_le_add (add_le_add bound le_rfl) le_rfl) le_rfl)

def method (L : ℕ) (pos : 0 < L) (amp : Bool) : Public.Mode :=
  if amp then .amplified L pos else .once

def coefficient (q : ℕ) (amp : Bool) : ℝ := if amp then 2 else q

theorem event_le (enc : PK → M → R → C) (keys : PMF (Fin u → PK))
    (B : CPA.Adversary u c PK M R C S K Z) (ps : List CPA.Phase)
    (r L : ℕ) (pos : 0 < L) (amp : Bool) :
    let E := Compile.online enc B ps
    eventCost enc keys B ps r L pos ≤ Online.Adversary.overhead (Slot u c) M S R r +
      coefficient (2*r) amp * Hybrid.win (Public.branch (Public.slotKeys c keys) enc
      (E.reduction E.serial (method L pos amp)) true) := by
  intro E
  cases amp
  · exact add_le_add le_rfl (min_le_left _ _)
  · exact add_le_add le_rfl (min_le_right _ _)

section
open DeferredSampling (mean_le mean_const)
local notation "μ" => DeferredSampling.mean

theorem mean_event [Nonempty X] (f e hit b j s : X → ℝ) (a v : ℝ) (q : ℕ) (amp : Bool)
    (step : ∀ t, f t ≤ e t + b t + j t + s t)
    (part : ∀ t, e t ≤ a + coefficient q amp * hit t) (bound : μ hit ≤ v) :
    μ f ≤ a + coefficient q amp * v + μ (fun t => b t + j t + s t) := by
  have basic := mean_le f (fun t => a + coefficient q amp * hit t + (b t + j t + s t))
    (fun t => by
      rw [← add_assoc, ← add_assoc]
      exact (step t).trans (add_le_add (add_le_add (add_le_add (part t) le_rfl) le_rfl) le_rfl))
  have nn : 0 ≤ coefficient q amp := by unfold coefficient; split <;> positivity
  refine basic.trans ?_
  have add (l r : X → ℝ) : μ (fun x => l x + r x) = μ l + μ r := by
    simp only [DeferredSampling.mean,Finset.sum_add_distrib,add_div]
  have mul (k : ℝ) (l : X → ℝ) : μ (fun x => k * l x) = k * μ l := by
    simp only [DeferredSampling.mean,← Finset.mul_sum,mul_div_assoc]
  rw [add,add,mean_const,mul]
  exact add_le_add (add_le_add le_rfl (mul_le_mul_of_nonneg_left bound nn)) le_rfl

end
end
end Frodo.Security.GHSFrodo

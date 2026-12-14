import SecurityProofs.Quantum.RewindBridge

/-! From a comparison conditioned on a fixed public setup and a good
message/salt tape to the unnormalized good part of the physical game. -/
namespace Frodo.Security.QuantumPuncture.Rewind.Online
open Public Serial Figure5MixtureSecurity Frodo SHAKEMatrix
open private Figure5QuantumCPA.mean_bind Figure5QuantumCPA.mean_pure
  from SecurityProofs.Quantum.Figure5.QuantumRecovery
open private Public.uniform_product from SecurityProofs.Quantum.RewindIND
open private DeferredSampling.resample from SecurityProofs.Shared.DeferredSampling
open scoped Classical
noncomputable section
set_option maxHeartbeats 400000
set_option maxRecDepth 4000
set_option synthInstance.maxSize 2000
set_option pp.maxSteps 300
attribute [local instance 2000] Classical.typeDecidableEq

/-- Exchange one entry of the uniform coin tape with a fresh coin. -/
theorem refresh {J R : Type} [Fintype J] [Fintype R] [Nonempty R]
    (j : J) (f : (J → R) → ℝ) :
    (∑ r : J → R, f r) / Fintype.card (J → R) =
      (∑ y : R, (∑ r : J → R, f (Function.update r j y)) / Fintype.card (J → R)) /
        Fintype.card R :=
  DeferredSampling.resample j (fun r _ => f r)

variable {J PK M R S C K : Type} [Fintype J] [Fintype PK] [Fintype M] [Nonempty M]
  [Fintype R] [Nonempty R] [Fintype S] [Nonempty S] [Fintype C] [Fintype K] [Nonempty K]

omit [Fintype PK] in
private theorem reorder {W : Type} (keys : PMF (J → PK)) (ν : PMF W) :
    (law keys ν : PMF (Draw J PK M R S W)) =
      keys.bind fun pk => ν.bind fun w => (flat (J → M)).bind fun m =>
        (flat (J → S)).bind fun s => (flat (J → R)).bind fun r => PMF.pure ⟨pk,m,r,s,w⟩ := by
  unfold law
  congr 1
  funext pk
  rw [PMF.bind_comm ν (flat (J → M))]
  congr 1
  funext m
  erw [PMF.bind_comm (flat (J → R)) (flat (J → S)), PMF.bind_comm ν (flat (J → S))]
  congr 1
  funext s
  exact PMF.bind_comm _ _ _

private theorem good_mean (keys : PMF (J → PK)) (F : Bool → Input J PK M R S C K → ℝ)
    (b : Bool) (v : J → M × S) :
    Physical.goodPart keys F b =
      mean keys fun pk => mean (flat (Coins J PK M C S K)) fun w =>
        (∑ t ∈ Fresh.completions pk ∅ v,
          (∑ r : J → R, F b ⟨pk,fun j => (t j).1,r,fun j => (t j).2,w⟩) /
            Fintype.card (J → R)) / Fintype.card (J → M × S) := by
  change mean (law keys (flat (Coins J PK M C S K))) (fun t : Input J PK M R S C K =>
    if eligible t.pk t.salt t.msg then F b t else 0) = _
  rw [reorder]
  simp only [Figure5QuantumCPA.mean_bind, Figure5QuantumCPA.mean_pure]
  apply congrArg (mean keys)
  funext pk
  apply congrArg (mean _)
  funext w
  let score := fun (m : J → M) (s : J → S) => mean (flat (J → R)) fun r =>
    if eligible pk s m then F b ⟨pk,m,r,s,w⟩ else 0
  erw [Public.uniform_product score, uniform_mean]
  apply congrArg (· / (Fintype.card (J → M × S) : ℝ))
  rw [Fresh.completions, Finset.sum_filter]
  apply Finset.sum_congr rfl
  intro t _
  simp [score, eligible]
  split
  · rw [uniform_mean, Fintype.card_fun, Nat.cast_pow]
  · rw [const_mean]

private theorem lift_diff {T : Type} [Fintype T] (μ : PMF T) (f g : T → ℝ)
    (d : ℝ) (within : ∀ i, |f i - g i| ≤ d) : |mean μ f - mean μ g| ≤ d :=
  (mean_abs_diff μ f g).trans ((mean_mono μ (g := fun _ => d)
    (fun i _ => within i)).trans_eq (const_mean ..))

/-- Histories with no good completions contribute zero. The remaining
conditional bounds are weighted by the probability of the good event. -/
theorem average_good (keys : PMF (J → PK))
    (F G : Bool → Serial.Input J PK M R S C K → ℝ) (b : Bool) (d : ℝ) (hd : 0 ≤ d)
    (localBound : ∀ (pk : J → PK) (w : Serial.Coins J PK M C S K) (v : J → M × S),
      (Fresh.completions pk ∅ v).Nonempty →
      |(∑ t ∈ Fresh.completions pk ∅ v,
        (∑ r : J → R, (F b ⟨pk,fun j => (t j).1,r,fun j => (t j).2,w⟩ -
          G b ⟨pk,fun j => (t j).1,r,fun j => (t j).2,w⟩)) / Fintype.card (J → R)) /
        (Fresh.completions pk ∅ v).card| ≤ d) :
    |Physical.goodPart keys F b - Physical.goodPart keys G b| ≤ d := by
  let v : J → M × S := Classical.choice inferInstance
  rw [good_mean keys F b v, good_mean keys G b v]
  apply lift_diff
  intro pk
  apply lift_diff
  intro w
  by_cases ok : (Fresh.completions pk ∅ v).Nonempty
  · have bound := localBound pk w v ok
    have pos : (0:ℝ) < (Fresh.completions pk ∅ v).card := by
      exact_mod_cast Finset.card_pos.mpr ok
    have size : ((Fresh.completions pk ∅ v).card:ℝ) ≤ Fintype.card (J → M × S) := by
      exact_mod_cast Finset.card_le_univ (Fresh.completions pk ∅ v)
    simp only [Finset.sum_sub_distrib, sub_div] at bound
    rw [← sub_div, abs_div, abs_of_nonneg (pos.le.trans size)]
    rw [← sub_div, abs_div, abs_of_nonneg pos.le] at bound
    exact (div_le_div_of_nonneg_left (abs_nonneg _) pos size).trans bound
  · simp [Finset.not_nonempty_iff_eq_empty.mp ok, hd]

end
end Frodo.Security.QuantumPuncture.Rewind.Online

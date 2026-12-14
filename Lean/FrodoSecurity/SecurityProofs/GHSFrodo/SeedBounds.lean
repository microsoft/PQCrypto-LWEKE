import SecurityProofs.AppendixC.MultiUserReject

/-! Two independent seed tapes use disjoint tags. A repeated address must
occur within one tape. A fixed query address can hit only one of them. -/
namespace Frodo.Security.GHSFrodo.SeedBounds
open Finset DeferredSampling
open scoped Classical
noncomputable section

def address {J K I L : Type} (s : (J → K) × (I → L)) : J ⊕ I → K ⊕ L :=
  Sum.map s.1 s.2

private theorem as_mean {T : Type} [Fintype T] [Nonempty T] (f : T → ℝ) :
    (∑ t : T, (PMF.uniformOfFintype T t).toReal * f t) = mean f := by
  simp only [PMF.uniformOfFintype_apply, ENNReal.toReal_inv, ENNReal.toReal_natCast,
    ← mul_sum, mean, div_eq_inv_mul]

variable (J K : Type) [Fintype J] [Fintype K] [Nonempty K]

/-- Convert a counting argument for a property of a uniform function to
a bound on its probability. -/
private theorem by_count (p : (J → K) → Prop) [DecidablePred p] (n : ℕ)
    (h : (univ.filter p).card * Fintype.card K ≤ n * Fintype.card (J → K)) :
    mean (fun f => if p f then (1:ℝ) else 0) ≤ (n:ℝ) / Fintype.card K := by
  have hk : (0:ℝ) < Fintype.card K := by exact_mod_cast (Fintype.card_pos : 0 < Fintype.card K)
  have hf : (0:ℝ) < Fintype.card (J → K) := by
    exact_mod_cast (Fintype.card_pos : 0 < Fintype.card (J → K))
  rw [mean, sum_boole, div_le_div_iff₀ hf hk]
  exact_mod_cast h

/-- Index a single tape by Fin |J| and use the pair count for one user. -/
private theorem one_collision :
    mean (fun f : J → K => if ¬Function.Injective f then (1:ℝ) else 0) ≤
      ((Fintype.card J).choose 2 : ℝ) / Fintype.card K := by
  refine by_count J K (fun f => ¬Function.Injective f) _ ?_
  let e := Fintype.equivFin J
  let g (f : J → K) : SaltCollision.Tape 1 (Fintype.card J) K := fun a => f (e.symm a.2)
  have h : (univ.filter (fun f : J → K => ¬Function.Injective f)).card ≤
      (SaltCollision.bad 1 (Fintype.card J) K).card := by
    apply card_le_card_of_injOn g
    · intro f hf
      apply SaltCollision.mem_bad.mpr
      have no := (mem_filter.mp hf).2
      contrapose! no
      intro j k eq
      apply e.injective
      have same : g f (0,e j) = g f (0,e k) := by simpa [g] using eq
      by_contra ne
      rcases lt_or_gt_of_ne ne with lt | gt
      · exact no 0 _ _ lt same
      · exact no 0 _ _ gt same.symm
    · intro f _ f' _ heq
      funext j
      simpa [g] using congrFun heq (0,e j)
  refine (Nat.mul_le_mul_right _ h).trans ?_
  simpa [SaltCollision.Tape, SaltCollision.Slot, Fintype.card_fun] using
    SaltCollision.bad_count 1 (Fintype.card J) K

private theorem one_hit (x : K) :
    mean (fun f : J → K => if x ∈ Set.range f then (1:ℝ) else 0) ≤
      (Fintype.card J : ℝ) / Fintype.card K := by
  refine by_count J K (fun f => x ∈ Set.range f) _ ?_
  let S := fun j : J => univ.filter (fun f : J → K => f j = x)
  have count (j : J) : (S j).card * Fintype.card K = Fintype.card (J → K) :=
    MultiUserReject.fixed_count J K j x
  have sub : univ.filter (fun f : J → K => x ∈ Set.range f) ⊆ univ.biUnion S := by
    intro f hf
    obtain ⟨j, hj⟩ := (mem_filter.mp hf).2
    exact mem_biUnion.mpr ⟨j, mem_univ _, mem_filter.mpr ⟨mem_univ _, hj⟩⟩
  refine (Nat.mul_le_mul_right _ ((card_le_card sub).trans card_biUnion_le)).trans ?_
  rw [sum_mul]
  simp only [count, sum_const, card_univ, smul_eq_mul, le_refl]

variable (I L : Type) [Fintype I] [Fintype L] [Nonempty L]

/-- Only equal seeds with the same tag can collide. -/
theorem collision :
    (∑ s : (J → K) × (I → L), (PMF.uniformOfFintype _ s).toReal *
      (if ¬Function.Injective (address s) then (1:ℝ) else 0)) ≤
      ((Fintype.card J).choose 2 : ℝ) / Fintype.card K +
      ((Fintype.card I).choose 2 : ℝ) / Fintype.card L := by
  rw [as_mean]
  refine le_trans ?_ (add_le_add (one_collision J K) (one_collision I L))
  let F := fun f : J → K => if ¬Function.Injective f then (1:ℝ) else 0
  let G := fun g : I → L => if ¬Function.Injective g then (1:ℝ) else 0
  have step : mean (fun s : (J → K) × (I → L) => F s.1 + G s.2) = mean F + mean G := by
    rw [mean_prod]
    have per (f : J → K) : mean (fun g => F f + G g) = F f + mean G := by
      simp only [add_comm (F f), mean_add_const]
    simp only [per, mean_add_const]
  rw [← step]
  apply div_le_div_of_nonneg_right _ (by positivity)
  apply sum_le_sum
  intro s _
  by_cases a : Function.Injective s.1 <;> by_cases b : Function.Injective s.2 <;>
    simp [F, G, address, a, b]

/-- A fixed address lies in one of the two tag domains. Take the larger
of their densities, uniformly over the choice of address. -/
theorem hit (x : K ⊕ L) :
    (∑ s : (J → K) × (I → L), (PMF.uniformOfFintype _ s).toReal *
      (if x ∈ Set.range (address s) then (1:ℝ) else 0)) ≤
      max ((Fintype.card J : ℝ) / Fintype.card K)
          ((Fintype.card I : ℝ) / Fintype.card L) := by
  rw [as_mean, mean_prod]
  cases x with
  | inl k =>
    refine le_trans ?_ ((one_hit J K k).trans (le_max_left ..))
    simp [address, Set.mem_range, Sum.exists]
  | inr l =>
    refine le_trans ?_ ((one_hit I L l).trans (le_max_right ..))
    simp [address, Set.mem_range, Sum.exists]

end
end Frodo.Security.GHSFrodo.SeedBounds

import SecurityProofs.Quantum.RewindSparse

/-! Conditional law of an unissued slot on a good tape. For each public
key, the values form a sample without replacement. We condition on an
arbitrary revealed subset and its values, allowing repeated public keys. -/
namespace Frodo.Security.QuantumPuncture.Rewind.Fresh
open Finset
open scoped Classical
noncomputable section
variable {J PK A : Type} [Fintype J] [Fintype A]

/-- Values of v outside D are ignored. For GHS take A = M × S. -/
def completions (pk : J → PK) (D : Finset J) (v : J → A) : Finset (J → A) :=
  univ.filter fun t => Function.Injective (fun i => (pk i, t i)) ∧ ∀ i ∈ D, t i = v i

def embed (p : PK) : A ↪ PK × A := ⟨fun b => (p,b), fun _ _ h => congrArg Prod.snd h⟩

def revealed (pk : J → PK) (D : Finset J) (v : J → A) : Finset (PK × A) :=
  D.image fun i => (pk i, v i)

/-- Exactly the available set used for the compressed-table occupancy bound. -/
def choices (pk : J → PK) (D : Finset J) (v : J → A) (j : J) :=
  Sparse.available (embed (pk j)) (revealed pk D v)

variable (pk : J → PK) (D : Finset J) (v : J → A) (j : J)

theorem mem_choices (b : A) :
    b ∈ choices pk D v j ↔ ∀ i ∈ D, pk i = pk j → v i ≠ b := by
  simp [choices, Sparse.available, revealed, show embed (pk j) b = (pk j,b) from rfl]

theorem fresh (hj : j ∉ D) (t : J → A) (ht : t ∈ completions pk D v) :
    t j ∈ choices pk D v j := by
  obtain ⟨good, seen⟩ := (mem_filter.mp ht).2
  apply (mem_choices ..).mpr
  intro i hi eq h
  have ij : i = j := good (Prod.ext eq ((seen i hi).trans h))
  exact hj (ij ▸ hi)

/-- Exchange the next value with an independent allowed value. Swapping
both values at every slot under this key preserves the good-tape condition. -/
private def exchange (pk : J → PK) (j : J) (u : (J → A) × A) : (J → A) × A :=
  (fun i => if pk i = pk j then Equiv.swap (u.1 j) u.2 (u.1 i) else u.1 i, u.1 j)

omit [Fintype J] [Fintype A] in
private theorem exchange_twice (u : (J → A) × A) :
    exchange pk j (exchange pk j u) = u := by
  apply Prod.ext
  · funext i
    by_cases h : pk i = pk j
    · simp only [exchange, h, ite_true, Equiv.swap_apply_left]
      rw [Equiv.swap_comm u.2, Equiv.swap_apply_self]
    · simp [exchange, h]
  · simp [exchange]

private theorem exchange_mem (hj : j ∉ D)
    (u : (J → A) × A) (hu : u ∈ completions pk D v ×ˢ choices pk D v j) :
    exchange pk j u ∈ completions pk D v ×ˢ choices pk D v j := by
  obtain ⟨ht,hb⟩ := mem_product.mp hu
  have next := fresh pk D v j hj _ ht
  obtain ⟨good,seen⟩ := (mem_filter.mp ht).2
  refine mem_product.mpr ⟨mem_filter.mpr ⟨mem_univ _,?_,?_⟩,next⟩
  · intro i k eq
    have same : pk i = pk k := congrArg Prod.fst eq
    have val : (exchange pk j u).1 i = (exchange pk j u).1 k := congrArg Prod.snd eq
    apply good
    refine Prod.ext same ?_
    change u.1 i = u.1 k
    by_cases h : pk k = pk j
    · simp only [exchange, same, h, ite_true] at val
      exact (Equiv.swap _ _).injective val
    · simpa only [exchange, same, ite_eq_right h] using val
  · intro i hi
    by_cases h : pk i = pk j
    · simp only [exchange, ite_eq_left h, seen i hi]
      exact Equiv.swap_apply_of_ne_of_ne ((mem_choices ..).mp next i hi h)
        ((mem_choices ..).mp hb i hi h)
    · simp only [exchange, ite_eq_right h, seen i hi]

/-- On a possible history the conditional expectation of any next-value
test is its uniform mean on the remaining values for this public key. -/
theorem uniform (hj : j ∉ D) (possible : (completions pk D v).Nonempty) (test : A → ℝ) :
    (∑ t ∈ completions pk D v, test (t j)) / (completions pk D v).card =
      (∑ b ∈ choices pk D v j, test b) / (choices pk D v j).card := by
  obtain ⟨t,ht⟩ := possible
  have pos : (0 : ℝ) < (completions pk D v).card :=
    by exact_mod_cast card_pos.mpr (show (completions pk D v).Nonempty from ⟨t,ht⟩)
  have left : (choices pk D v j).Nonempty := ⟨_,fresh pk D v j hj t ht⟩
  have pos' : (0 : ℝ) < (choices pk D v j).card := by exact_mod_cast card_pos.mpr left
  let pairs := completions pk D v ×ˢ choices pk D v j
  have sum : (∑ u ∈ pairs, test (u.1 j)) = ∑ u ∈ pairs, test u.2 :=
    sum_nbij' (exchange pk j) (exchange pk j) (exchange_mem pk D v j hj)
      (exchange_mem pk D v j hj) (fun u _ => exchange_twice pk j u)
      (fun u _ => exchange_twice pk j u) (fun _ _ => rfl)
  simp only [pairs, sum_product, sum_const, nsmul_eq_mul, ← mul_sum] at sum
  rw [div_eq_div_iff pos.ne' pos'.ne', mul_comm, mul_comm _ ((completions pk D v).card : ℝ)]
  exact sum

/-- Once b is revealed, the remaining tape is again uniform on completions
for the enlarged history. -/
theorem next_completions (hj : j ∉ D) (b : A) :
    completions pk (insert j D) (Function.update v j b) =
      (completions pk D v).filter fun t => t j = b := by
  ext t
  have old : (∀ i ∈ D, t i = Function.update v j b i) ↔ (∀ i ∈ D, t i = v i) := by
    apply forall_congr'
    intro i
    apply forall_congr'
    intro hi
    rw [Function.update_of_ne (show i ≠ j from fun eq => hj (eq ▸ hi))]
  simp only [completions, mem_filter, mem_univ, true_and, forall_mem_insert,
    Function.update_self, old]
  tauto

theorem next_possible (hj : j ∉ D) (possible : (completions pk D v).Nonempty)
    (b : A) (hb : b ∈ choices pk D v j) :
    (completions pk (insert j D) (Function.update v j b)).Nonempty := by
  obtain ⟨t,ht⟩ := possible
  rw [next_completions pk D v j hj]
  have h := mem_product.mp (exchange_mem pk D v j hj (t,b) (mem_product.mpr ⟨ht,hb⟩))
  exact ⟨_, mem_filter.mpr ⟨h.1, by simp [exchange]⟩⟩

/-- The same sampling rule disintegrates a test of the whole tape, so it
can be iterated with the next slot chosen from the revealed history. -/
theorem next_mean (hj : j ∉ D) (possible : (completions pk D v).Nonempty)
    (test : (J → A) → ℝ) :
    (∑ t ∈ completions pk D v, test t) / (completions pk D v).card =
      (∑ b ∈ choices pk D v j,
        (∑ t ∈ completions pk (insert j D) (Function.update v j b), test t) /
          (completions pk (insert j D) (Function.update v j b)).card) /
        (choices pk D v j).card := by
  let part (b : A) := (completions pk D v).filter fun t => t j = b
  let value (b : A) := (∑ t ∈ part b, test t) / (part b).card
  simp_rw [next_completions pk D v j hj]
  refine Eq.trans ?_ (uniform pk D v j hj possible value)
  apply congrArg (· / ((completions pk D v).card : ℝ))
  have group := sum_fiberwise_of_maps_to (M := ℝ) (s := completions pk D v) (t := choices pk D v j)
    (g := fun t : J → A => t j) (fresh pk D v j hj)
  rw [← group test, ← group (fun t => value (t j))]
  apply sum_congr rfl
  intro b hb
  have pos := next_possible pk D v j hj possible b hb
  rw [next_completions pk D v j hj] at pos
  have nz : ((part b).card : ℝ) ≠ 0 := by exact_mod_cast (card_pos.mpr pos).ne'
  change (∑ t ∈ part b, test t) = ∑ t ∈ part b, value (t j)
  trans ∑ _t ∈ part b, value b
  · rw [sum_const, nsmul_eq_mul]
    exact (mul_div_cancel₀ _ nz).symm
  · exact sum_congr rfl fun t ht => congrArg value (mem_filter.mp ht).2.symm

end
end Frodo.Security.QuantumPuncture.Rewind.Fresh

import SecurityProofs.Quantum.RewindOccupancy

/-! Presampling the real keys. For any fixed good slot tape, exchange
the table entries at the slots with an independent vector of keys.
The test sees the entire random table, including its use before issuance. -/
namespace Frodo.Security.QuantumPuncture.Rewind.Patch
open scoped Classical
noncomputable section
variable {J X K PK M C S : Type}

def patch (x : J → X) (H : X → K) (k : J → K) : X → K :=
  Function.extend x k H

theorem at_slot (x : J → X) (inj : Function.Injective x)
    (H : X → K) (k : J → K) (j : J) : patch x H k (x j) = k j :=
  inj.extend_apply k H j

theorem outside (x : J → X) (H : X → K) (k : J → K) (t : X)
    (off : ∀ j, x j ≠ t) : patch x H k t = H t :=
  Function.extend_apply' k H t (not_exists.mpr off)

private def exchange (x : J → X) (u : (X → K) × (J → K)) : (X → K) × (J → K) :=
  (patch x u.1 u.2, u.1 ∘ x)

private theorem exchange_twice (x : J → X) (inj : Function.Injective x) :
    Function.Involutive (exchange (K:=K) x) := by
  rintro ⟨H,k⟩
  apply Prod.ext
  · change patch x (patch x H k) (H ∘ x) = H
    funext t
    by_cases hit : ∃ j, x j = t
    · obtain ⟨j,rfl⟩ := hit
      exact at_slot x inj _ _ j
    · rw [outside _ _ _ _ (not_exists.mp hit), outside _ _ _ _ (not_exists.mp hit)]
  · exact funext (at_slot x inj H k)

/-- This holds for any test, including an acceptance probability computed
using the whole table in an adaptive quantum interaction. -/
theorem presample [Fintype J] [Fintype X] [Fintype K] [Nonempty K]
    (x : J → X) (inj : Function.Injective x) (test : (X → K) → (J → K) → ℝ) :
    (∑ H : X → K, test H (H ∘ x)) / Fintype.card (X → K) =
      (∑ H : X → K, ∑ k : J → K, test (patch x H k) k) /
        ((Fintype.card (X → K) : ℝ) * Fintype.card (J → K)) := by
  let swap : Equiv.Perm ((X → K) × (J → K)) :=
    ⟨exchange x, exchange x, exchange_twice x inj, exchange_twice x inj⟩
  have sum := Equiv.sum_comp swap (fun u => test u.1 (u.1 ∘ x))
  have pair (H : X → K) (k : J → K) :
      test (swap (H,k)).1 ((swap (H,k)).1 ∘ x) = test (patch x H k) k :=
    congrArg (test (patch x H k)) (funext (at_slot x inj H k))
  simp only [Fintype.sum_prod_type, pair, Finset.sum_const, Finset.card_univ, nsmul_eq_mul,
    ← Finset.mul_sum] at sum
  have nz : (Fintype.card (J → K) : ℝ) ≠ 0 := by exact_mod_cast Fintype.card_ne_zero
  rw [sum, mul_comm (Fintype.card (X → K) : ℝ), mul_div_mul_left _ _ nz]

abbrev Address (PK M C S : Type) := PK × M × C × S

def triple (t : Address PK M C S) : PK × M × S := (t.1,t.2.1,t.2.2.2)

def addresses (x : J → PK × M × S) (cipher : J → C) (j : J) : Address PK M C S :=
  ((x j).1, (x j).2.1, cipher j, (x j).2.2)

theorem addresses_injective (x : J → PK × M × S) (cipher : J → C)
    (good : Function.Injective x) : Function.Injective (addresses x cipher) :=
  fun _ _ eq => good (congrArg triple eq)

/-- The monitor may ignore the ciphertext component of every query. -/
theorem off_mark (x : J → PK × M × S) (cipher : J → C)
    (H : Address PK M C S → K) (k : J → K) (t : Address PK M C S)
    (off : ∀ j, x j ≠ triple t) : patch (addresses x cipher) H k t = H t :=
  outside _ _ _ _ fun j eq => off j (congrArg triple eq)

end
end Frodo.Security.QuantumPuncture.Rewind.Patch

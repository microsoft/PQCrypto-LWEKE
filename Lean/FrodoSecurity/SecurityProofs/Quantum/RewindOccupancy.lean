import SecurityProofs.AppendixC.SaltCollision

/-! An average bound on the largest public-key/salt bucket. The key labels
may coincide. Counting all equal-salt slot pairs suffices for every labelling. -/
namespace Frodo.Security.QuantumPuncture.Rewind
open scoped Classical
open Finset
noncomputable section

variable {J PK S : Type} [Fintype J]

def fiber (p : J → PK) (s : J → S) (a : PK × S) : Finset J :=
  univ.filter fun j => (p j, s j) = a

@[simp] theorem mem_fiber {p : J → PK} {s : J → S} {i : J} {a : PK × S} :
    i ∈ fiber p s a ↔ (p i, s i) = a := by simp [fiber]

def occupancy (p : J → PK) (s : J → S) : ℕ :=
  univ.sup fun j => (fiber p s (p j, s j)).card

theorem fiber_le_occupancy (p : J → PK) (s : J → S) (a : PK × S) :
    (fiber p s a).card ≤ occupancy p s := by
  by_cases h : (fiber p s a).Nonempty
  · obtain ⟨j,hj⟩ := h
    have key : (p j, s j) = a := mem_fiber.mp hj
    rw [← key]
    exact le_sup (f := fun k => (fiber p s (p k, s k)).card) (mem_univ j)
  · simp [not_nonempty_iff_eq_empty.mp h]

private def ordered (s : J → S) : Finset (J × J) :=
  univ.offDiag.filter fun a => s a.1 = s a.2

/-- A bucket of size k contributes k(k−1) ordered pairs, at least 2(k−1). -/
private theorem twice_le (p : J → PK) (s : J → S) :
    2 * occupancy p s ≤ 2 + (ordered s).card := by
  have point (a : PK × S) : 2 * (fiber p s a).card ≤ 2 + (ordered s).card := by
    have sub : (fiber p s a).offDiag ⊆ ordered s := by
      intro z hz
      obtain ⟨hi,hj,ne⟩ := mem_offDiag.mp hz
      have eq : (p z.1,s z.1) = (p z.2,s z.2) :=
        (mem_fiber.mp hi).trans (mem_fiber.mp hj).symm
      exact mem_filter.mpr ⟨mem_offDiag.mpr ⟨mem_univ _,mem_univ _,ne⟩,congrArg Prod.snd eq⟩
    have h := card_le_card sub
    rw [offDiag_card] at h
    by_cases small : (fiber p s a).card < 2
    · omega
    · have big := Nat.mul_le_mul_right ((fiber p s a).card - 1) (le_of_not_gt small)
      rw [Nat.mul_sub_left_distrib, Nat.mul_sub_left_distrib, Nat.mul_one, Nat.mul_one] at big
      omega
  have le : occupancy p s ≤ (2 + (ordered s).card) / 2 := by
    unfold occupancy
    apply Finset.sup_le_iff.mpr
    intro j _
    have := point (p j, s j)
    omega
  omega

private theorem ordered_total (S : Type) [Fintype S] :
    (∑ s : J → S, (ordered s).card) * Fintype.card S =
      2 * (Fintype.card J).choose 2 * Fintype.card (J → S) := by
  simp only [ordered, card_filter]
  rw [sum_comm, sum_mul]
  have eq (a : J × J) (ha : a ∈ (univ : Finset J).offDiag) :
      (∑ s : J → S, if s a.1 = s a.2 then 1 else 0) * Fintype.card S =
        Fintype.card (J → S) := by
    rw [← card_filter]
    exact SaltCollision.equal_entries_count J S a.1 a.2 (mem_offDiag.mp ha).2.2
  rw [sum_congr rfl eq, sum_const, smul_eq_mul, offDiag_card, card_univ]
  have law : 2 * (Fintype.card J).choose 2 =
      Fintype.card J * Fintype.card J - Fintype.card J := by
    rw [mul_comm, Nat.choose_two_right, ← sum_range_id, sum_range_id_mul_two,
      Nat.mul_sub_left_distrib, Nat.mul_one]
  rw [law]

/-- Average number of slots a single public query can address. -/
theorem occupancy_mean (p : J → PK) (S : Type) [Fintype S] [Nonempty S] :
    (∑ s : J → S, (occupancy p s : ℝ)) / Fintype.card (J → S) ≤
      1 + ((Fintype.card J).choose 2 : ℝ) / Fintype.card S := by
  have bound := sum_le_sum (s:=univ) fun (s : J → S) _ => twice_le p s
  rw [← mul_sum, sum_add_distrib, sum_const, smul_eq_mul, card_univ] at bound
  have h := Nat.mul_le_mul_right (Fintype.card S) bound
  rw [add_mul, ordered_total] at h
  have h' : (2 * ∑ s : J → S, (occupancy p s : ℝ)) * Fintype.card S ≤
      Fintype.card (J → S) * 2 * (Fintype.card S:ℝ) +
      2 * ((Fintype.card J).choose 2:ℝ) * Fintype.card (J → S) := by exact_mod_cast h
  have den : (0:ℝ) < Fintype.card (J → S) := by exact_mod_cast Fintype.card_pos
  have pos : (0:ℝ) < Fintype.card S := by exact_mod_cast Fintype.card_pos
  rw [← div_self pos.ne', ← add_div, div_le_div_iff₀ den pos]
  linarith only [h']

private theorem duplicate_le {M : Type} (p : J → PK) (s : J → M × S) :
    2 * (if Function.Injective (fun j => (p j, s j)) then 0 else 1) ≤ (ordered s).card := by
  split
  · simp
  next h =>
    simp only [Function.Injective, not_forall] at h
    obtain ⟨i,j,eq,ne⟩ := h
    have large : 1 < (fiber p s (p j, s j)).card :=
      one_lt_card.mpr ⟨i,mem_fiber.mpr eq,j,mem_fiber.mpr rfl,ne⟩
    have two := lt_of_lt_of_le large (fiber_le_occupancy p s (p j, s j))
    have := twice_le p s
    omega

/-- A repeated full oracle address must repeat both the message and salt,
even for public keys shared by several users. -/
theorem duplicate_mean (p : J → PK) (M S : Type)
    [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] :
    (∑ t : J → M × S, if Function.Injective (fun j => (p j,t j)) then (0:ℝ) else 1) /
        Fintype.card (J → M × S) ≤
      ((Fintype.card J).choose 2 : ℝ) / (Fintype.card M * (Fintype.card S:ℝ)) := by
  have bound := sum_le_sum (s:=univ) fun (t : J → M × S) _ => duplicate_le p t
  rw [← mul_sum] at bound
  have h := Nat.mul_le_mul_right (Fintype.card (M × S)) bound
  rw [ordered_total, Fintype.card_prod] at h
  have den : (0:ℝ) < Fintype.card (J → M × S) := by exact_mod_cast Fintype.card_pos
  have pos : (0:ℝ) < Fintype.card M * (Fintype.card S:ℝ) := by
    exact_mod_cast Nat.mul_pos (Fintype.card_pos (α:=M)) (Fintype.card_pos (α:=S))
  apply (div_le_div_iff₀ den pos).mpr
  apply le_of_mul_le_mul_left _ (by norm_num : (0:ℝ) < 2)
  rw [← mul_assoc, ← mul_assoc 2 (((Fintype.card J).choose 2):ℝ)]
  exact_mod_cast h

end
end Frodo.Security.QuantumPuncture.Rewind

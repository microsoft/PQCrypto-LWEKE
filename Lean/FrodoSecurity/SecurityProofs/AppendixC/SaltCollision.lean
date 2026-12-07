import SecurityProofs.Shared.Hybrid
import Mathlib.Algebra.BigOperators.Intervals
import Mathlib.Algebra.BigOperators.Group.Finset.Sigma
import Mathlib.Data.Fintype.CardEmbedding
import Mathlib.Data.Fintype.Sigma
import Mathlib.Data.Fintype.Prod
import Mathlib.Data.Nat.Choose.Basic
import Mathlib.Tactic.FieldSimp

/-! The birthday term for repeated message/salt pairs under the same user.
An independent uniform tape preassigns a fresh pair for each allowed challenge
slot. Even when queries are interleaved adaptively, a collision among slots
actually visited is a collision in the complete tape. -/
namespace Frodo.Security.SaltCollision
open Finset
noncomputable section
open scoped Classical

abbrev Slot (users calls : Nat) := Fin users × Fin calls
abbrev Tape (users calls : Nat) (X : Type) := Slot users calls → X
abbrev PairIndex (calls : Nat) := (j : Fin calls) × Fin j.val

private def lower (p : PairIndex calls) : Fin calls := ⟨p.2.val, lt_trans p.2.isLt p.1.isLt⟩

def bad (users calls : Nat) (X : Type) [Fintype X] : Finset (Tape users calls X) :=
  (univ : Finset (Fin users × PairIndex calls)).biUnion fun (u,p) =>
    univ.filter (fun t => t (u,lower p) = t (u,p.1))

theorem mem_bad {t : Tape users calls X} [Fintype X] :
    t ∈ bad users calls X ↔ ∃ u i j, i < j ∧ t (u,i) = t (u,j) := by
  classical
  simp only [bad, mem_biUnion, mem_univ, true_and, mem_filter, Prod.exists]
  constructor
  · rintro ⟨u,p,h⟩
    exact ⟨u, lower p, p.1, p.2.isLt, h⟩
  · rintro ⟨u,i,j,h,e⟩
    exact ⟨u, ⟨j, ⟨i.val,h⟩⟩, e⟩

private theorem good_iff {t : Tape users calls X} [Fintype X] :
    t ∉ bad users calls X ↔ ∀ u, Function.Injective (fun j => t (u,j)) := by
  constructor
  · intro h u i j e
    by_contra ne
    rcases lt_or_gt_of_ne ne with lt | gt
    · exact h (mem_bad.mpr ⟨u,i,j,lt,e⟩)
    · exact h (mem_bad.mpr ⟨u,j,i,gt,e.symm⟩)
  · intro h he
    obtain ⟨u,i,j,lt,e⟩ := mem_bad.mp he
    exact lt.ne (h u e)

private def goodEquiv (users calls : Nat) (X : Type) [Fintype X] :
    ↥((bad users calls X)ᶜ) ≃ (Fin users → (Fin calls ↪ X)) where
  toFun t u := ⟨fun j => t.val (u,j), good_iff.mp (mem_compl.mp t.property) u⟩
  invFun e := ⟨fun p => e p.1 p.2, mem_compl.mpr (good_iff.mpr (fun u => (e u).injective))⟩
  left_inv _ := rfl
  right_inv _ := rfl

theorem exact_count (users calls : Nat) (X : Type) [Fintype X] :
    (bad users calls X).card + ((Fintype.card X).descFactorial calls)^users =
      (Fintype.card X)^(users*calls) := by
  classical
  have hc := Fintype.card_congr (goodEquiv users calls X)
  simp only [Fintype.card_coe, Fintype.card_fun, Fintype.card_embedding_eq, Fintype.card_fin] at hc
  have total := (bad users calls X).card_add_card_compl
  rw [hc] at total
  simpa [Tape, Slot] using total

/-- One freely chosen coordinate stores precisely the information lost by
forcing a collision on a fixed pair. -/
private def restore (I X : Type) [DecidableEq I] (i j : I) (ne : i ≠ j) :
    ({t : I → X // t i = t j} × X) ≃ (I → X) where
  toFun p := Function.update p.1.val j p.2
  invFun t := (⟨Function.update t j (t i), by simp [Function.update_of_ne ne]⟩, t j)
  left_inv p := by
    obtain ⟨⟨t,h⟩, v⟩ := p
    apply Prod.ext
    · apply Subtype.ext
      funext k
      by_cases e : k = j
      · subst k; simp [ne,h]
      · simp [Function.update_of_ne e]
    · simp
  right_inv t := by
    funext k
    by_cases e : k = j
    · subst k; simp
    · simp [Function.update_of_ne e]

/-- The fraction of finite random functions taking the same value at two distinct inputs is 1 / |X|. -/
theorem equal_entries_count (I X : Type) [Fintype I] [DecidableEq I] [Fintype X]
    (i j : I) (ne : i ≠ j) :
    (univ.filter (fun t : I → X => t i = t j)).card * Fintype.card X =
      Fintype.card (I → X) := by
  classical
  rw [← Fintype.card_subtype, ← Fintype.card_prod]
  exact Fintype.card_congr (restore I X i j ne)

private theorem index_count (calls : Nat) : Fintype.card (PairIndex calls) = calls.choose 2 := by
  rw [Fintype.card_sigma]
  simp only [Fintype.card_fin]
  rw [Fin.sum_univ_eq_sum_range (fun i => i), sum_range_id, Nat.choose_two_right]

theorem bad_count (users calls : Nat) (X : Type) [Fintype X] :
    (bad users calls X).card * Fintype.card X ≤
      (users * calls.choose 2) * Fintype.card (Tape users calls X) := by
  classical
  let S := fun p : Fin users × PairIndex calls => univ.filter
    (fun t : Tape users calls X => t (p.1, lower p.2) = t (p.1, p.2.1))
  have pair (p : Fin users × PairIndex calls) :
      (S p).card * Fintype.card X = Fintype.card (Tape users calls X) := by
    apply equal_entries_count
    intro h
    have h' : lower p.2 = p.2.1 := congrArg Prod.snd h
    exact (Nat.ne_of_lt p.2.2.isLt) (congrArg Fin.val h')
  calc
    _ ≤ (∑ p, (S p).card) * Fintype.card X := Nat.mul_le_mul_right _ card_biUnion_le
    _ = ∑ p : Fin users × PairIndex calls, Fintype.card (Tape users calls X) := by
      rw [sum_mul]
      simp only [pair]
    _ = _ := by simp only [sum_const, card_univ, nsmul_eq_mul, Fintype.card_prod, Fintype.card_fin, index_count, Nat.cast_id]

/-- Exact cardinality interpretation of probability for the uniform full tape. -/
def probability (users calls : Nat) (X : Type) [Fintype X] : ℝ :=
  ((bad users calls X).card : ℝ) / Fintype.card (Tape users calls X)

theorem probability_eq_pmf (users calls : Nat) (X : Type) [Fintype X] [Nonempty X] :
    probability users calls X =
    ((PMF.uniformOfFintype (Tape users calls X)).toOuterMeasure
      (↑(bad users calls X) : Set (Tape users calls X))).toReal := by
  classical
  rw [PMF.toOuterMeasure_uniformOfFintype_apply]
  let s := bad users calls X
  have h : Fintype.card (↑s : Set (Tape users calls X)) = s.card := by
    exact (Fintype.card_congr (Equiv.refl (↥s))).trans (Fintype.card_coe s)
  simp only [probability, ENNReal.toReal_div, ENNReal.toReal_natCast]
  rw [h]

/-- Probability of at least one same-user collision. The complement is the
number of injections from each user's call slots into the pair alphabet. -/
theorem probability_exact (users calls : Nat) (X : Type) [Fintype X] [Nonempty X] :
    probability users calls X = 1 -
      ((Fintype.card X).descFactorial calls : ℝ)^users / (Fintype.card X : ℝ)^(users*calls) := by
  have h : ((bad users calls X).card : ℝ) +
      ((Fintype.card X).descFactorial calls : ℝ)^users = (Fintype.card X : ℝ)^(users*calls) := by
    exact_mod_cast exact_count users calls X
  have hx : (0 : ℝ) < Fintype.card X := by exact_mod_cast (Fintype.card_pos : 0 < Fintype.card X)
  simp only [probability, Tape, Slot, Fintype.card_fun, Fintype.card_prod, Fintype.card_fin,
    Nat.cast_pow]
  field_simp [ne_of_gt hx]
  linarith

theorem birthday_bound (users calls : Nat) (Msg Salt : Type)
    [Fintype Msg] [Nonempty Msg] [Fintype Salt] [Nonempty Salt] :
    probability users calls (Msg × Salt) ≤
      (users : ℝ) * calls.choose 2 / (Fintype.card Msg * (Fintype.card Salt : ℝ)) := by
  have h := bad_count users calls (Msg × Salt)
  let z := Fintype.card (Tape users calls (Msg × Salt))
  have hz : (0 : ℝ) < z := by exact_mod_cast (Fintype.card_pos : 0 < Fintype.card (Tape users calls (Msg × Salt)))
  have hm : (0 : ℝ) < Fintype.card Msg := by exact_mod_cast (Fintype.card_pos : 0 < Fintype.card Msg)
  have hs : (0 : ℝ) < Fintype.card Salt := by exact_mod_cast (Fintype.card_pos : 0 < Fintype.card Salt)
  unfold probability
  apply (div_le_div_iff₀ hz (mul_pos hm hs)).mpr
  rw [← Nat.cast_mul, ← Fintype.card_prod]
  exact_mod_cast h

theorem normalized_birthday_bound (users calls : Nat) (Msg Salt : Type)
    [Fintype Msg] [Nonempty Msg] [Fintype Salt] [Nonempty Salt] :
    2 * probability users calls (Msg × Salt) ≤
      (users : ℝ) * calls * (calls - 1 : Nat) /
        (Fintype.card Msg * (Fintype.card Salt : ℝ)) := by
  have law : calls.choose 2 * 2 = calls * (calls - 1) := by
    rw [← sum_range_id_mul_two, sum_range_id, Nat.choose_two_right]
  have realLaw : (calls.choose 2 : ℝ) * 2 = (calls : ℝ) * ((calls - 1 : Nat) : ℝ) := by
    exact_mod_cast law
  calc
    _ ≤ 2 * ((users : ℝ) * calls.choose 2 / (Fintype.card Msg * (Fintype.card Salt : ℝ))) :=
      mul_le_mul_of_nonneg_left (birthday_bound users calls Msg Salt) (by norm_num)
    _ = _ := by rw [mul_div_assoc', ← mul_assoc, mul_comm 2, mul_assoc, mul_comm 2 (calls.choose 2 : ℝ), realLaw]; ring

/-- Every visited same-user collision is contained in the full tape event,
for any choice of the visited slots, including a choice depending on the tape. -/
theorem visited_collision {t : Tape users calls X} [Fintype X]
    (visited : Tape users calls X → Slot users calls → Prop)
    (u : Fin users) (i j : Fin calls) (_hi : visited t (u,i)) (_hj : visited t (u,j))
    (hij : i < j) (eqn : t (u,i) = t (u,j)) : t ∈ bad users calls X :=
  mem_bad.mpr ⟨u, i, j, hij, eqn⟩

/-- The traversal may decide which slots to visit from the full tape.
Counting only duplicate pairs among visited slots preserves the birthday bound. -/
theorem visited_bound (users calls : Nat) (Msg Salt : Type)
    [Fintype Msg] [Nonempty Msg] [Fintype Salt] [Nonempty Salt]
    (visited : Tape users calls (Msg × Salt) → Slot users calls → Prop) :
    let occurs := fun t : Tape users calls (Msg × Salt) =>
      ∃ u i j, visited t (u,i) ∧ visited t (u,j) ∧ i < j ∧ t (u,i) = t (u,j)
    (((univ.filter occurs).card : ℝ) / Fintype.card (Tape users calls (Msg × Salt))) ≤
      (users : ℝ) * calls.choose 2 / (Fintype.card Msg * (Fintype.card Salt : ℝ)) := by
  intro occurs
  have sub : univ.filter occurs ⊆ bad users calls (Msg × Salt) := by
    intro t ht
    obtain ⟨u,i,j,hi,hj,hij,e⟩ := (mem_filter.mp ht).2
    exact visited_collision visited u i j hi hj hij e
  apply le_trans _ (birthday_bound users calls Msg Salt)
  apply div_le_div_of_nonneg_right _ (by positivity)
  exact_mod_cast Finset.card_le_card sub

end
end Frodo.Security.SaltCollision

import SecurityProofs.AppendixC.SaltCollision
import Mathlib.Data.Finset.Powerset
import Mathlib.Combinatorics.Pigeonhole
import Mathlib.Data.Nat.Choose.Bounds

/-! Tail bound for a single salt occurring in at least t+1 challenge slots
of one user. Only the salt is compared. Message/salt-pair collisions have a
different probability and are treated in FrodoSaltCollision. -/
namespace Frodo.Security.SaltMultiplicity
open Finset SaltCollision
noncomputable section
open scoped Classical

def occurs (t : Nat) (f : Tape users calls X) : Prop :=
  ∃ u : Fin users, ∃ s : X, t + 1 ≤ (univ.filter (fun j : Fin calls => f (u,j) = s)).card

def badSalts (users calls t : Nat) (X : Type) [Fintype X] : Finset (Tape users calls X) :=
  univ.filter (occurs t)

private abbrev Windows (calls t : Nat) := ↥((univ : Finset (Fin calls)).powersetCard (t + 1))

private theorem window_card (w : Windows calls t) : w.val.card = t + 1 :=
  (mem_powersetCard.mp w.property).2

private theorem window_nonempty (w : Windows calls t) : w.val.Nonempty :=
  card_pos.mp (by rw [window_card]; omega)

private def anchor (w : Windows calls t) : Fin calls := w.val.min' (window_nonempty w)

private theorem anchor_mem (w : Windows calls t) : anchor w ∈ w.val := min'_mem _ _

private def indices (u : Fin users) (w : Windows calls t) : Finset (Slot users calls) :=
  (w.val.erase (anchor w)).map ⟨Prod.mk u, fun _ _ h => congrArg Prod.snd h⟩

private theorem card_indices (u : Fin users) (w : Windows calls t) : (indices u w).card = t := by
  rw [indices, card_map, card_erase_of_mem (anchor_mem w), window_card, Nat.add_sub_cancel]

private theorem indices_iff (u : Fin users) (w : Windows calls t) (s : Slot users calls) :
    s ∈ indices u w ↔ s.1 = u ∧ s.2 ≠ anchor w ∧ s.2 ∈ w.val := by
  obtain ⟨v,j⟩ := s
  simp only [indices, Finset.mem_map, Finset.mem_erase, Function.Embedding.coeFn_mk, Prod.mk.injEq]
  constructor
  · rintro ⟨a, ⟨ha1, ha2⟩, h⟩; cases h; exact ⟨rfl, ha1, ha2⟩
  · rintro ⟨rfl, h1, h2⟩; exact ⟨j, ⟨h1, h2⟩, rfl⟩

private def aligned (u : Fin users) (w : Windows calls t) (f : Tape users calls X) : Prop :=
  ∀ i ∈ indices u w, f i = f (u, anchor w)

private theorem occurs_iff (t : Nat) (f : Tape users calls X) :
    occurs t f ↔ ∃ u : Fin users, ∃ w : Windows calls t, aligned u w f := by
  constructor
  · rintro ⟨u, salt,h⟩
    obtain ⟨s,sub,card⟩ := exists_subset_card_eq h
    let w : Windows calls t := ⟨s, mem_powersetCard.mpr ⟨subset_univ _,card⟩⟩
    refine ⟨u,w,?_⟩
    rintro ⟨v,j⟩ hj
    obtain ⟨rfl,_,mem⟩ := (indices_iff _ _ _).mp hj
    exact (mem_filter.mp (sub mem)).2.trans (mem_filter.mp (sub (anchor_mem w))).2.symm
  · rintro ⟨u,w,h⟩
    refine ⟨u, f (u,anchor w), ?_⟩
    rw [← window_card w]
    apply card_le_card
    intro j hj
    apply mem_filter.mpr
    refine ⟨mem_univ _,?_⟩
    by_cases e : j = anchor w
    · simp [e]
    · exact h (u,j) ((indices_iff _ _ _).mpr ⟨rfl,e,hj⟩)

private def reconstruct {I X : Type} [DecidableEq I] (s : Finset I) (a : I) (ha : a ∉ s) :
    ({f : I → X // ∀ i ∈ s, f i = f a} × (↥s → X)) ≃ (I → X) where
  toFun z i := if h : i ∈ s then z.2 ⟨i,h⟩ else z.1.val i
  invFun f := (⟨fun i => if i ∈ s then f a else f i, by intros i h; simp [h,ha]⟩,
              fun i => f i)
  left_inv z := by
    obtain ⟨⟨f,h⟩,v⟩ := z
    apply Prod.ext
    · apply Subtype.ext
      funext i
      by_cases hi : i ∈ s
      · simp [hi,ha,h i hi]
      · simp [hi]
    · funext i
      simp [i.property]
  right_inv f := by
    funext i
    by_cases hi : i ∈ s <;> simp [hi]

private theorem align_count (I X : Type) [Fintype I] [Fintype X] [DecidableEq I]
    (s : Finset I) (a : I) (ha : a ∉ s) :
    (univ.filter (fun f : I → X => ∀ i ∈ s, f i = f a)).card * (Fintype.card X)^s.card =
      Fintype.card (I → X) := by
  classical
  rw [← Fintype.card_subtype, ← Fintype.card_coe s, ← Fintype.card_fun, ← Fintype.card_prod]
  exact Fintype.card_congr (reconstruct s a ha)

private theorem oneWindow (u : Fin users) (w : Windows calls t) (X : Type) [Fintype X] :
    (univ.filter (aligned u w : Tape users calls X → Prop)).card * (Fintype.card X)^t =
      Fintype.card (Tape users calls X) := by
  classical
  have ha : (u, anchor w) ∉ indices u w := fun hi => ((indices_iff _ _ _).mp hi).2.1 rfl
  have h := align_count (Slot users calls) X (indices u w) (u,anchor w) ha
  rw [card_indices] at h
  refine Eq.trans ?_ h
  apply congrArg (fun z => z * (Fintype.card X)^t)
  apply congrArg Finset.card
  ext f
  simp only [mem_filter,mem_univ,true_and,aligned]

theorem overloaded_count (users calls t : Nat) (X : Type) [Fintype X] :
    (badSalts users calls t X).card * (Fintype.card X)^t ≤
      (users * calls.choose (t+1)) * Fintype.card (Tape users calls X) := by
  classical
  let W := Fin users × Windows calls t
  let s := fun p : W => univ.filter (aligned p.1 p.2 : Tape users calls X → Prop)
  have hw : Fintype.card W = users * calls.choose (t+1) := by
    simp [W, Windows, Fintype.card_prod, card_powersetCard]
  have inc : badSalts users calls t X ⊆ univ.biUnion s := by
    intro f hf
    obtain ⟨u,w,h⟩ := (occurs_iff t f).mp (mem_filter.mp hf).2
    exact mem_biUnion.mpr ⟨(u,w),mem_univ _,mem_filter.mpr ⟨mem_univ _,h⟩⟩
  calc
    _ ≤ (∑ p, (s p).card) * (Fintype.card X)^t :=
      Nat.mul_le_mul_right _ ((card_le_card inc).trans card_biUnion_le)
    _ = ∑ _ : W, Fintype.card (Tape users calls X) := by
      rw [sum_mul]
      exact sum_congr rfl fun p _ => oneWindow p.1 p.2 X
    _ = _ := by simp only [sum_const, card_univ, nsmul_eq_mul, hw, Nat.cast_id]

/-- PMF probability of a (t+1)-fold salt repetition at any one user. -/
def probability (users calls t : Nat) (X : Type) [Fintype X] [Nonempty X] : ℝ :=
  ((PMF.uniformOfFintype (Tape users calls X)).toOuterMeasure
    (↑(badSalts users calls t X) : Set (Tape users calls X))).toReal

private theorem probability_ratio (users calls t : Nat) (X : Type) [Fintype X] [Nonempty X] :
    probability users calls t X = ((badSalts users calls t X).card : ℝ) /
      Fintype.card (Tape users calls X) := by
  unfold probability
  rw [PMF.toOuterMeasure_uniformOfFintype_apply]
  let s := badSalts users calls t X
  have h : Fintype.card (↑s : Set (Tape users calls X)) = s.card :=
    (Fintype.card_congr (Equiv.refl (↥s))).trans (Fintype.card_coe s)
  simp only [ENNReal.toReal_div, ENNReal.toReal_natCast]
  rw [h]

theorem occupancy_bound (users calls t : Nat) (X : Type) [Fintype X] [Nonempty X] :
    probability users calls t X ≤
      (users : ℝ) * calls.choose (t+1) / (Fintype.card X : ℝ)^t := by
  rw [probability_ratio]
  have ht : (0 : ℝ) < Fintype.card (Tape users calls X) := by exact_mod_cast Fintype.card_pos
  have hx : (0 : ℝ) < Fintype.card X := by exact_mod_cast Fintype.card_pos
  apply (div_le_div_iff₀ ht (pow_pos hx _)).mpr
  exact_mod_cast overloaded_count users calls t X

/-- The same bound holds if an adaptive traversal visits only some slots;
the visited set can be any function of the entire tape. -/
theorem visited_bound (users calls t : Nat) (X : Type) [Fintype X] [Nonempty X]
    (visited : Tape users calls X → Slot users calls → Prop) :
    let event := fun f : Tape users calls X =>
      ∃ u : Fin users, ∃ s : X,
        t + 1 ≤ (univ.filter (fun j : Fin calls => visited f (u,j) ∧ f (u,j) = s)).card
    (((univ.filter event).card : ℝ) / Fintype.card (Tape users calls X)) ≤
      (users : ℝ) * calls.choose (t+1) / (Fintype.card X : ℝ)^t := by
  intro event
  have sub : univ.filter event ⊆ badSalts users calls t X := by
    intro f hf
    obtain ⟨u,s,hs⟩ := (mem_filter.mp hf).2
    apply mem_filter.mpr
    refine ⟨mem_univ _,u,s,hs.trans (card_le_card ?_)⟩
    intro j hj
    exact mem_filter.mpr ⟨mem_univ _,(mem_filter.mp hj).2.2⟩
  apply le_trans _ (occupancy_bound users calls t X)
  rw [probability_ratio]
  apply div_le_div_of_nonneg_right _ (by positivity)
  exact_mod_cast card_le_card sub

/-- The occupancy tail vanishes when fewer than t+1 slots are available. -/
theorem impossible (users calls t : Nat) (X : Type) [Fintype X] [Nonempty X]
    (hc : calls ≤ t) : probability users calls t X = 0 := by
  have h := occupancy_bound users calls t X
  rw [Nat.choose_eq_zero_of_lt (show calls < t+1 by omega)] at h
  simp only [Nat.cast_zero, mul_zero, zero_div] at h
  apply h.antisymm
  exact ENNReal.toReal_nonneg

/-- A per-user query cap matters: once the pigeonhole threshold is passed,
all tapes overload, independently of the distribution of salts. -/
theorem forced (users calls t : Nat) (X : Type) [Fintype X] [Nonempty X]
    (hu : 0 < users) (hc : Fintype.card X * t < calls) : probability users calls t X = 1 := by
  have h : badSalts users calls t X = univ := by
    apply eq_univ_of_forall
    intro f
    let u : Fin users := ⟨0,hu⟩
    have hc' : Fintype.card X * t < Fintype.card (Fin calls) := by simpa using hc
    obtain ⟨s,hs⟩ := Fintype.exists_lt_card_fiber_of_mul_lt_card (fun j => f (u,j)) hc'
    exact mem_filter.mpr ⟨mem_univ _,u,s,hs⟩
  rw [probability_ratio,h,card_univ, div_self]
  exact_mod_cast (Fintype.card_ne_zero : Fintype.card (Tape users calls X) ≠ 0)

/-- eFrodoKEM has just one possible (zero-bit) salt. -/
theorem zero_bit_salt (users calls t : Nat) (hu : 0 < users) :
    probability users calls t (Fin 1) = if calls ≤ t then 0 else 1 := by
  split_ifs with h
  · exact impossible _ _ _ _ h
  · exact forced _ _ _ _ hu (by simpa using (lt_of_not_ge h))

/-- Explicit fourfold-repetition bound using Table 2's bit length. -/
theorem fourfold (users calls bits : Nat) :
    probability users calls 3 (Fin (2^bits)) ≤
      (users : ℝ) * calls^4 / (24 * (2:ℝ)^(bits*3)) := by
  apply le_trans (occupancy_bound users calls 3 (Fin (2^bits)))
  rw [Fintype.card_fin, Nat.cast_pow, Nat.cast_ofNat, ← pow_mul]
  have h : (calls.choose 4 : ℝ) ≤ (calls : ℝ)^4 / 24 := by
    simpa only [show Nat.factorial 4 = 24 by decide, Nat.cast_ofNat]
      using (Nat.choose_le_pow_div (α := ℝ) 4 calls)
  calc
    _ ≤ (users : ℝ) * ((calls : ℝ)^4/24) / (2:ℝ)^(bits*3) := by gcongr
    _ = _ := by ring

/-- The numerical budget in the GHS example is an explicit hypothesis.
This corollary gives a per-user tail and scales linearly with the user count. -/
theorem budget_64 (users calls bits exponent : Nat) (budget : calls ≤ 2^64)
    (hexp : bits * 3 = 256 + exponent) :
    probability users calls 3 (Fin (2^bits)) ≤ (users : ℝ) / (24 * (2:ℝ)^exponent) := by
  have hc : (calls : ℝ) ≤ (2:ℝ)^64 := by exact_mod_cast budget
  apply le_trans (fourfold users calls bits)
  rw [hexp,pow_add]
  calc
    _ ≤ (users : ℝ) * ((2:ℝ)^64)^4 / (24 * ((2:ℝ)^256 * (2:ℝ)^exponent)) := by gcongr
    _ = _ := by rw [← pow_mul]; ring_nf

/-- Salted FrodoKEM-640, -976, and -1344 (either public-matrix generator),
under the displayed per-key query budget. -/
theorem table2_budget_64 (users calls : Nat) (budget : calls ≤ 2^64) :
    probability users calls 3 (Fin (2^256)) ≤ (users : ℝ) / (24 * (2:ℝ)^512) ∧
    probability users calls 3 (Fin (2^384)) ≤ (users : ℝ) / (24 * (2:ℝ)^896) ∧
    probability users calls 3 (Fin (2^512)) ≤ (users : ℝ) / (24 * (2:ℝ)^1280) :=
  ⟨budget_64 users calls 256 512 budget rfl, budget_64 users calls 384 896 budget rfl,
    budget_64 users calls 512 1280 budget rfl⟩

end
end Frodo.Security.SaltMultiplicity

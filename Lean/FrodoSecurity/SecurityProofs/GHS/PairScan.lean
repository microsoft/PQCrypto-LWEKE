import SecurityProofs.GHS.PairDefs

/-! All public-key comparisons for the first-collision rule can be made
in one batch. The decoder uses only the resulting bits, the private
secrets and the tie-breaking bit. -/
namespace Frodo.Security.GHS.Theorem7.Pair
open Extract

variable {PK SK : Type} {u : ℕ}

/-- Each cell compares a real or private key against one earlier real key.
The first coordinate is true for a private key and false for a real key. -/
abbrev Comparison (u : ℕ) := Bool × (Σ j : Fin (u-1), Fin (j.val+1))

theorem comparison_count (u : ℕ) : Fintype.card (Comparison u) = u * (u-1) := by
  have sum (n : ℕ) : 2 * ∑ i ∈ Finset.range n, (i + 1) = (n + 1) * n := by
    induction n with
    | zero => simp
    | succ n ih =>
      rw [Finset.sum_range_succ, mul_add, ih]
      ring
  rw [Fintype.card_prod, Fintype.card_bool, Fintype.card_sigma]
  simp only [Fintype.card_fin]
  rw [Fin.sum_univ_eq_sum_range (fun i => i + 1), sum]
  cases u <;> simp

private def earlier (j : Fin (u-1)) (i : Fin (j.val+1)) : Fin u :=
  ⟨i.val, by omega⟩

/-- One public-key equality test per table cell. -/
def answers [DecidableEq PK] (pk : Fin u → PK) (ys : Fin (u-1) → PK × SK)
    (c : Comparison u) : Bool :=
  let j := c.2.1
  decide (pk (earlier j c.2.2) = if c.1 then (ys j).1 else pk (pos j))

private def positions (bits : Comparison u → Bool) (j : Fin (u-1)) (side : Bool) :=
  Finset.univ.filter fun i => bits ⟨side, j, i⟩ = true

private def rows (bits : Comparison u → Bool) :=
  Finset.univ.filter fun j => (positions bits j false).Nonempty ∨ (positions bits j true).Nonempty

private def chooseMatch (bits : Comparison u → Bool) (sk : Fin (u-1) → SK) (j : Fin (u-1))
    (b : Bool) : Option (Fin u × SK) :=
  if hy : (positions bits j true).Nonempty then
    if ¬ (positions bits j false).Nonempty ∨ b = true then
      some (earlier j ((positions bits j true).min' hy), sk j)
    else none
  else none

/-- Return both the all-clear flag and the selected challenge target. -/
def scan (bits : Comparison u → Bool) (sk : Fin (u-1) → SK) (b : Bool) :
    Bool × Option (Fin u × SK) :=
  if h : (rows bits).Nonempty then
    (false, chooseMatch bits sk ((rows bits).min' h) b)
  else (true, none)

open scoped Classical

private theorem prefix_unique {pk : Fin u → PK} {yk : Fin (u-1) → PK} {j : Fin (u-1)}
    (hf : first pk yk j) {i l : Fin u} (hi : i < pos j) (hl : l < pos j)
    (eq : pk i = pk l) : i = l := by
  have distinct (a z : Fin u) (az : a < z) (hz : z < pos j) : pk a ≠ pk z := by
    let k : Fin (u-1) := ⟨z.val-1, by omega⟩
    have hk : pos k = z := by ext; simp only [pos, k]; omega
    have lt : k < j := by
      rw [← hk] at hz
      exact Nat.lt_of_succ_lt_succ hz
    intro bad
    exact hf.2 k lt (.inl ⟨a, by rw [hk]; exact az, by rw [hk]; exact bad⟩)
  rcases lt_trichotomy i l with h | h | h
  · exact (distinct _ _ h hl eq).elim
  · exact h
  · exact (distinct _ _ h hi eq.symm).elim

variable [DecidableEq PK] (pk : Fin u → PK) (ys : Fin (u-1) → PK × SK)

private theorem nonempty_iff (j : Fin (u-1)) (side : Bool) :
    (positions (answers pk ys) j side).Nonempty ↔
      hit pk j (if side then (ys j).1 else pk (pos j)) := by
  simp only [Finset.Nonempty, positions, Finset.mem_filter, Finset.mem_univ, true_and,
    answers, decide_eq_true_eq]
  constructor
  · rintro ⟨i,hi⟩
    exact ⟨earlier j i, i.isLt, hi⟩
  · rintro ⟨i,lt,hi⟩
    exact ⟨⟨i.val, lt⟩, hi⟩

private theorem row_iff (j : Fin (u-1)) :
    j ∈ rows (answers pk ys) ↔ clash pk (pub ys) j := by
  simp [rows, nonempty_iff, clash, pub]

private theorem chooseMatch_eq (j : Fin (u-1)) (hf : first pk (pub ys) j) (b : Bool) :
    chooseMatch (answers pk ys) (fun k => (ys k).2) j b = select pk ys j b := by
  have private_eq : (positions (answers pk ys) j true).Nonempty ↔ hit pk j (ys j).1 :=
    nonempty_iff pk ys j true
  have real_eq : (positions (answers pk ys) j false).Nonempty ↔ hit pk j (pk (pos j)) :=
    nonempty_iff pk ys j false
  unfold chooseMatch select
  by_cases hy : hit pk j (ys j).1
  · have hx := private_eq.mpr hy
    rw [dite_eq_left hx, dite_eq_left hy]
    let i := (positions (answers pk ys) j true).min' hx
    have hm : i ∈ positions (answers pk ys) j true := Finset.min'_mem _ hx
    have hkey : pk (earlier j i) = (ys j).1 := by
      simpa only [positions, Finset.mem_filter, Finset.mem_univ, true_and, answers,
        ite_true, decide_eq_true_eq] using hm
    have eq : earlier j i = hy.choose :=
      prefix_unique hf i.isLt hy.choose_spec.1 (hkey.trans hy.choose_spec.2.symm)
    unfold i at eq
    simp only [real_eq, eq]
  · rw [dite_eq_right (mt private_eq.mp hy), dite_eq_right hy]

theorem scan_correct (b : Bool) :
    scan (answers pk ys) (fun j => (ys j).2) b = (decide (clear pk ys), pick pk ys b) := by
  unfold scan pick
  by_cases h : (rows (answers pk ys)).Nonempty
  · let j := (rows (answers pk ys)).min' h
    have hf : first pk (pub ys) j := by
      refine ⟨(row_iff pk ys j).mp (Finset.min'_mem _ h), ?_⟩
      intro k lt bad
      exact (not_lt_of_ge (Finset.min'_le _ _ ((row_iff pk ys k).mpr bad))) lt
    have stop : ¬clear pk ys := fun clear => clear j hf.1
    have same : (exists_first pk ys stop).choose = j :=
      first_unique (exists_first pk ys stop).choose_spec hf
    rw [dite_eq_left h, dite_eq_right stop, same, decide_eq_false stop, chooseMatch_eq pk ys j hf]
  · have no : clear pk ys := fun j bad => h ⟨j, (row_iff pk ys j).mpr bad⟩
    rw [dite_eq_right h, dite_eq_left no, decide_eq_true no]

end Frodo.Security.GHS.Theorem7.Pair

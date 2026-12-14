import SecurityProofs.GHS.Extract

/-! For each real key after the first, compare it and one independent
private key against the earlier real public keys. At the first matching
position use the private secret on a private-only hit, and on a double
hit use it exactly when the independent tie-breaking bit is true. -/
namespace Frodo.Security.GHS.Theorem7.Pair
open Extract
open scoped Classical
noncomputable section

variable {PK SK : Type} {u : ℕ}

/-- Position j on the private list corresponds to j+1 on the real list. -/
def pos (j : Fin (u-1)) : Fin u := ⟨j.val+1, by omega⟩

def hit (pk : Fin u → PK) (j : Fin (u-1)) (p : PK) : Prop :=
  ∃ i, i < pos j ∧ pk i = p

def clash (pk : Fin u → PK) (yk : Fin (u-1) → PK) (j : Fin (u-1)) : Prop :=
  hit pk j (pk (pos j)) ∨ hit pk j (yk j)

def first (pk : Fin u → PK) (yk : Fin (u-1) → PK) (j : Fin (u-1)) : Prop :=
  clash pk yk j ∧ ∀ k, k < j → ¬ clash pk yk k

def clear (pk : Fin u → PK) (ys : Fin (u-1) → PK × SK) : Prop :=
  ∀ j, ¬ clash pk (pub ys) j

theorem clear_inj (pk : Fin u → PK) (ys : Fin (u-1) → PK × SK) (h : clear pk ys) :
    Function.Injective pk := by
  have diff (i k : Fin u) (lt : i < k) : pk i ≠ pk k := by
    let j : Fin (u-1) := ⟨k.val-1, by omega⟩
    have hj : pos j = k := by ext; simp only [pos, j]; omega
    intro eq
    exact h j (.inl ⟨i, by rw [hj]; exact lt, by rw [hj]; exact eq⟩)
  intro i k eq
  rcases lt_trichotomy i k with lt | e | gt
  · exact (diff i k lt eq).elim
  · exact e
  · exact (diff k i gt eq.symm).elim

theorem exists_first (pk : Fin u → PK) (ys : Fin (u-1) → PK × SK) (h : ¬clear pk ys) :
    ∃ j, first pk (pub ys) j := by
  let s := Finset.univ.filter (clash pk (pub ys))
  have hs : s.Nonempty := by
    obtain ⟨j,hj⟩ := not_forall.mp h
    exact ⟨j, Finset.mem_filter.mpr ⟨Finset.mem_univ _,not_not.mp hj⟩⟩
  refine ⟨s.min' hs, (Finset.mem_filter.mp (s.min'_mem hs)).2, ?_⟩
  intro k lt bad
  exact (not_lt_of_ge (s.min'_le k (Finset.mem_filter.mpr ⟨Finset.mem_univ _,bad⟩))) lt

theorem first_unique {pk : Fin u → PK} {yk : Fin (u-1) → PK} {j k : Fin (u-1)}
    (a : first pk yk j) (b : first pk yk k) : j = k := by
  rcases lt_trichotomy j k with lt | e | gt
  · exact (b.2 _ lt a.1).elim
  · exact e
  · exact (a.2 _ gt b.1).elim

def select (pk : Fin u → PK) (ys : Fin (u-1) → PK × SK) (j : Fin (u-1))
    (b : Bool) : Option (Fin u × SK) :=
  if h : hit pk j (ys j).1 then
    if ¬ hit pk j (pk (pos j)) ∨ b = true then some (h.choose, (ys j).2) else none
  else none

def pick (pk : Fin u → PK) (ys : Fin (u-1) → PK × SK) (b : Bool) : Option (Fin u × SK) :=
  if h : clear pk ys then none else select pk ys (exists_first pk ys h).choose b

def paid (pk : Fin u → PK) (ys : Fin (u-1) → PK × SK) (b : Bool)
    (w : PK × SK → ℝ) (β : ℝ) : ℝ :=
  if clear pk ys then 0 else
    match pick pk ys b with
    | some (i,sk) => 2 * w (pk i,sk) - β
    | none => β

end
end Frodo.Security.GHS.Theorem7.Pair

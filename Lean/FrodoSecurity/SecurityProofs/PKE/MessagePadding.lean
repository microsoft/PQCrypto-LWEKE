import SecurityProofs.Correctness.SeededEncryption
import Mathlib.Algebra.BigOperators.Fin
import Mathlib.Data.List.FinRange

/-! Fill a truncated list with distinct indexed messages. Only the first
min(g, |M|) candidates are materialized. Frodo messages use the base-256
digits of their index, starting with the least significant byte. -/
namespace Frodo.Security.Theorem3PaddedList

class MessageIndex (M : Type) where
  size : ℕ
  get : Fin size → M
  bijective : Function.Bijective get

noncomputable instance (priority := low) ofFintype [Fintype M] : MessageIndex M where
  size := Fintype.card M
  get := (Fintype.equivFin M).symm
  bijective := (Fintype.equivFin M).symm.bijective

instance bytesIndex (n : ℕ) : MessageIndex (Frodo.Ietf.Bytes n) where
  size := 256^n
  get k := Vector.ofFn (fun i => UInt8.ofFin ((finFunctionFinEquiv.symm k) i))
  bijective := (finFunctionFinEquiv.symm.trans (SeededEncryption.bytesEquiv n)).bijective

variable {M : Type} [idx : MessageIndex M]

def candidates (g : ℕ) : List M :=
  List.ofFn (fun i : Fin (min g idx.size) => idx.get (i.castLE (min_le_right _ _)))

theorem candidates_length (g : ℕ) : (candidates (M:=M) g).length = min g idx.size := by
  simp [candidates]

theorem candidates_distinct (g : ℕ) : (candidates (M:=M) g).Nodup := by
  apply List.nodup_ofFn_ofInjective
  intro i j h
  exact Fin.ext (congrArg (fun k : Fin idx.size => k.val) (idx.bijective.injective h))

variable [DecidableEq M]

def padList (g : ℕ) (xs : List M) : List M :=
  let hits := (xs.take g).dedup
  let fresh := (candidates g).filter (fun y => decide (y ∉ hits))
  hits ++ fresh.take (min g idx.size - hits.length)

def pad (g : ℕ) (xs : List M) : Finset M := (padList g xs).toFinset

theorem padList_retains (g : ℕ) (xs : List M) {x : M} (hx : x ∈ xs.take g) : x ∈ padList g xs :=
  List.mem_append_left _ (List.mem_dedup.mpr hx)

variable [Fintype M]

omit [DecidableEq M] in
theorem size_eq : idx.size = Fintype.card M := by
  simpa using Fintype.card_congr (Equiv.ofBijective idx.get idx.bijective)

theorem padList_spec (g : ℕ) (xs : List M) :
    (padList g xs).Nodup ∧ (padList g xs).length = min g (Fintype.card M) := by
  let hits := (xs.take g).dedup
  let K := min g idx.size
  let c := candidates (M:=M) g
  let fresh := c.filter (fun y => decide (y ∉ hits))
  have hnodup : hits.Nodup := List.nodup_dedup _
  have cn : c.Nodup := candidates_distinct g
  have fnodup : fresh.Nodup := cn.filter _
  have hin : hits.length ≤ K := by
    apply le_min
    · exact (List.dedup_sublist _).length_le.trans (List.length_take_le g xs)
    · rw [size_eq,← List.toFinset_card_of_nodup hnodup]; exact Finset.card_le_univ _
  have subset : c.toFinset ⊆ hits.toFinset ∪ fresh.toFinset := by
    intro y hy
    by_cases keep : y ∈ hits
    · exact Finset.mem_union_left _ (by simpa using keep)
    · apply Finset.mem_union_right
      simpa [fresh,keep] using hy
  have enough := (Finset.card_le_card subset).trans (Finset.card_union_le _ _)
  rw [List.toFinset_card_of_nodup cn,List.toFinset_card_of_nodup hnodup,List.toFinset_card_of_nodup fnodup] at enough
  have cc : c.length = K := candidates_length _
  change (hits ++ fresh.take (K-hits.length)).Nodup ∧ (hits ++ fresh.take (K-hits.length)).length = _
  constructor
  · apply List.nodup_append.mpr
    refine ⟨hnodup, (List.take_sublist _ _).nodup fnodup, ?_⟩
    intro y hy z hz eq
    subst z
    have yf : y ∈ fresh := List.mem_of_mem_take hz
    exact (of_decide_eq_true (List.mem_filter.mp yf).2) hy
  · rw [List.length_append,List.length_take,min_eq_left (by omega : K-hits.length ≤ fresh.length), Nat.add_sub_of_le hin]
    exact congrArg (min g) size_eq

theorem pad_spec (g : ℕ) (xs : List M) :
    (xs.take g).toFinset ⊆ pad g xs ∧ (pad g xs).card = min g (Fintype.card M) :=
  ⟨fun _ hx => List.mem_toFinset.mpr (padList_retains g xs (List.mem_toFinset.mp hx)),
    (List.toFinset_card_of_nodup (padList_spec g xs).1).trans (padList_spec g xs).2⟩

theorem take_pad (g : ℕ) (xs : List M) : (padList g xs).take g = padList g xs :=
  List.take_of_length_le ((padList_spec g xs).2.trans_le (min_le_left _ _))

theorem contains (g : ℕ) (xs : List M) (m : M) (hit : m ∈ xs.take g) :
    m ∈ (padList g xs).take g := by rw [take_pad]; exact padList_retains _ _ hit

end Frodo.Security.Theorem3PaddedList

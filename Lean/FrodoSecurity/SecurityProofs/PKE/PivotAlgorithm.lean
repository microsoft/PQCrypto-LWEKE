import SecurityProofs.PKE.Theorem4
import Mathlib.LinearAlgebra.LinearIndependent.Lemmas

/-! Executable row selection by incremental elimination over F₂.
Pivot values are materialized after each row operation. Selected indices always
refer to rows of the original input. -/
namespace Frodo.Security.NormalForm.PivotAlgorithm
open Matrix Submodule

abbrev F := ZMod 2

/-- Store a row in an indexed array, avoiding repeated recomputation of its coefficients. -/
def storeRow (x : Vec n) : Vec n :=
  let entries := Vector.ofFn x
  fun j => entries[j.val]

@[simp] theorem storeRow_eq (x : Vec n) : storeRow x = x := by
  funext j
  simp [storeRow]

structure Step (n t : Nat) where
  index : Fin t
  column : Fin n
  row : Vec n

/-- Evaluate the projection accumulated from the accepted pivots. -/
def residual : List (Step n t) → Vec n → Vec n
  | [], x => x
  | b :: bs, x =>
    let z := residual bs x
    let coefficient := z b.column
    storeRow (z - coefficient • b.row)

def firstOne (v : Vec n) : Option (Fin n) :=
  (List.finRange n).find? fun j => decide (v j ≠ 0)

theorem firstOne_none {v : Vec n} (h : firstOne v = none) : v = 0 := by
  funext j
  simpa using List.find?_eq_none.mp h j (List.mem_finRange j)

theorem firstOne_some {v : Vec n} {j : Fin n} (h : firstOne v = some j) : v j = 1 := by
  have hn : v j ≠ 0 := by simpa using List.find?_some h
  exact (show ∀ z : F, z ≠ 0 → z = 1 by decide) _ hn

def extend (A : Design n t) (i : Fin t) (steps : List (Step n t)) : List (Step n t) :=
  let v := residual steps (A i)
  match firstOne v with
  | none => steps
  | some j => ⟨i,j,v⟩ :: steps

/-- Process the slots from the end of the supplied traversal to the beginning. -/
def run (A : Design n t) : List (Fin t) → List (Step n t)
  | [] => []
  | i :: is => extend A i (run A is)

def selected (A : Design n t) : List (Step n t) := run A (List.finRange t)

def source (A : Design n t) (l : List (Step n t)) (k : Fin l.length) : Vec n :=
  A (l.get k).index

private theorem source_cons (A : Design n t) (b : Step n t) (l : List (Step n t)) :
    source A (b::l) = Fin.cons (A b.index) (source A l) := by
  funext j
  refine Fin.cases ?_ (fun i => ?_) j <;> rfl

private def kill (b : Step n t) : Vec n →ₗ[F] Vec n where
  toFun z := z - z b.column • b.row
  map_add' x y := by funext i; simp [add_mul]; ring
  map_smul' c x := by funext i; simp [mul_sub]; ring

private def project : List (Step n t) → Vec n →ₗ[F] Vec n
  | [] => LinearMap.id
  | b::bs => (kill b).comp (project bs)

private theorem residual_eq (s : List (Step n t)) (x : Vec n) : residual s x = project s x := by
  induction s with
  | nil => rfl
  | cons b s ih => simp only [residual,storeRow_eq,ih]; rfl

/-- The selected original rows form an independent family and a row reduces to zero
exactly when it lies in their span. -/
structure Valid (A : Design n t) (s : List (Step n t)) : Prop where
  independent : LinearIndependent F (source A s)
  ker_eq : LinearMap.ker (project s) = span F (Set.range (source A s))

private theorem valid_nil (A : Design n t) : Valid A [] := by
  letI : IsEmpty (Fin ([] : List (Step n t)).length) := inferInstanceAs (IsEmpty (Fin 0))
  refine ⟨linearIndependent_empty_type,?_⟩
  simp [project,Set.range_eq_empty]

private theorem valid_cons (A : Design n t) (s : List (Step n t)) (i : Fin t)
    (v : Vec n) (p : Fin n) (hv : v = project s (A i)) (hp : v p = 1)
    (hs : Valid A s) : Valid A (⟨i,p,v⟩::s) := by
  classical
  let b : Step n t := ⟨i,p,v⟩
  have new_not_mem : A i ∉ span F (Set.range (source A s)) := by
    rw [← hs.ker_eq]
    intro hz
    have hzero : v = 0 := hv.trans hz
    simp [hzero] at hp
  have prev : span F (Set.range (source A s)) ≤ LinearMap.ker (project (b::s)) := by
    rw [← hs.ker_eq]
    intro x hx
    exact show kill b (project s x) = 0 by rw [show project s x = 0 from hx, map_zero]
  have own : A i ∈ LinearMap.ker (project (b::s)) := by
    change project s (A i) - project s (A i) p • v = 0
    rw [← hv,hp,one_smul,sub_self]
  refine ⟨?_,le_antisymm ?_ ?_⟩
  · rw [source_cons]
    rw [Fintype.linearIndependent_iff]
    intro g hg
    dsimp only [List.length_cons] at g hg ⊢
    rw [Fin.sum_univ_succ] at hg
    simp only [Fin.cons_zero, Fin.cons_succ] at hg
    have hg0 : g 0 = 0 := by
      by_contra h0
      apply new_not_mem
      have hAi : A i = -(g 0)⁻¹ • ∑ j : Fin s.length, g j.succ • source A s j := by
        have h1 : g 0 • A i = -(∑ j : Fin s.length, g j.succ • source A s j) := eq_neg_of_add_eq_zero_left hg
        have h2 := congrArg ((g 0)⁻¹ • ·) h1
        rw [smul_smul, inv_mul_cancel₀ h0, one_smul, smul_neg, ← neg_smul] at h2
        exact h2
      rw [hAi]
      exact Submodule.smul_mem _ _ (Submodule.sum_mem _ fun j _ =>
        Submodule.smul_mem _ _ (Submodule.subset_span ⟨j, rfl⟩))
    rw [hg0, zero_smul, zero_add] at hg
    have hrest := Fintype.linearIndependent_iff.mp hs.independent (fun j => g j.succ) hg
    intro k
    refine Fin.cases hg0 (fun j => hrest j) k
  · intro x hz
    rw [source_cons, Fin.range_cons]
    let c := project s x p
    have eqv : project s x = c • v := sub_eq_zero.mp hz
    have rem : x - c • A i ∈ span F (Set.range (source A s)) := by
      rw [← hs.ker_eq,LinearMap.mem_ker,map_sub,map_smul,← hv,eqv,sub_self]
    have incl : span F (Set.range (source A s)) ≤ span F (insert (A i) (Set.range (source A s))) :=
      span_mono (Set.subset_insert _ _)
    exact (sub_add_cancel x (c • A i)) ▸
      (span F (insert (A i) (Set.range (source A s)))).add_mem (incl rem)
        (smul_mem _ c (subset_span (Set.mem_insert _ _)))
  · rw [source_cons,Fin.range_cons,span_le]
    exact Set.insert_subset own (fun x hx => prev (subset_span hx))

private theorem run_valid (A : Design n t) (slots : List (Fin t)) : Valid A (run A slots) := by
  induction slots with
  | nil => exact valid_nil A
  | cons i slots ih =>
    simp only [run,extend]
    split
    · exact ih
    · rename_i j h
      exact valid_cons A _ i _ j (residual_eq _ _) (firstOne_some h) ih

private theorem run_kills (A : Design n t) (slots : List (Fin t)) :
    ∀ i ∈ slots, project (run A slots) (A i) = 0 := by
  induction slots with
  | nil => simp
  | cons j slots ih =>
    intro i hi
    rw [List.mem_cons] at hi
    simp only [run, extend]
    split
    · rename_i hn
      rcases hi with rfl | hi
      · rw [← residual_eq]; exact firstOne_none hn
      · exact ih i hi
    · rename_i col h
      rcases hi with rfl | hi
      · change project _ (A i) - project _ (A i) col • residual _ (A i) = 0
        rw [← residual_eq, firstOne_some h,one_smul,sub_self]
      · change kill _ (project (run A slots) (A i)) = 0
        rw [ih i hi,map_zero]

theorem selected_independent (A : Design n t) : LinearIndependent F (source A (selected A)) :=
  (run_valid A _).independent

theorem selected_span (A : Design n t) :
    span F (Set.range (source A (selected A))) = span F (Set.range A.row) := by
  apply le_antisymm
  · apply span_mono
    rintro x ⟨i,rfl⟩
    exact ⟨_,rfl⟩
  · rw [selected, span_le, ← (run_valid A (List.finRange t)).ker_eq]
    rintro x ⟨i,rfl⟩
    exact run_kills A _ i (List.mem_finRange i)

theorem selected_length (A : Design n t) (h : Function.Injective A.mulVec) :
    (selected A).length = n := by
  have H := linearIndependent_iff_card_eq_finrank_span.mp (selected_independent A)
  change Fintype.card (Fin (selected A).length) = Module.finrank F (span F (Set.range (source A (selected A)))) at H
  rw [selected_span, ← A.rank_eq_finrank_span_row, A.rank_eq_finrank_span_cols] at H
  simpa using H.trans (linearIndependent_iff_card_eq_finrank_span.mp
    (Matrix.mulVec_injective_iff.mp h)).symm


/-- Record the selected input row indices as an embedding if enough pivots were found. -/
def indices (A : Design n t) (h : (selected A).length = n) : Fin n ↪ Fin t where
  toFun i := ((selected A).get (Fin.cast h.symm i)).index
  inj' := by
    intro i j hij
    apply Fin.cast_injective h.symm
    apply (selected_independent A).injective
    exact congrArg (fun k => A k) hij

theorem binary_unit (A : Design n t) (h : (selected A).length = n) :
    IsUnit (A.submatrix (indices A h) id) :=
  Matrix.linearIndependent_rows_iff_isUnit.mp
    ((selected_independent A).comp (Fin.cast h.symm) (Fin.cast_injective _))

theorem lifted_unit (Y : Matrix (Fin t) (Fin n) (RingQ d))
    (h : (selected (Y.map (parity d))).length = n) :
    IsUnit (Y.submatrix (indices (Y.map (parity d)) h) id) := by
  apply (Matrix.isUnit_iff_isUnit_det _).mpr
  apply unit_of_parity_ne_zero
  rw [RingHom.map_det]
  exact ((Matrix.isUnit_iff_isUnit_det _).mp (binary_unit _ h)).ne_zero

/-- The row selector and dimension check are executable. The mathematical
inverse used to package the resulting game pivot is Mathlib's nonsingular inverse. -/
noncomputable def gameSelector (d n t : Nat) : NormalGame.Selector (RingQ d) n t := fun Y =>
  if h : (selected (Y.map (parity d))).length = n then
    let pick := indices (Y.map (parity d)) h
    let P := Y.submatrix pick id
    let hd := (P.isUnit_iff_isUnit_det).mp (lifted_unit Y h)
    some ⟨pick, P⁻¹, P.nonsing_inv_mul hd, P.mul_nonsing_inv hd⟩
  else none

theorem algorithm_abort (d n k : Nat) :
    NormalGame.abort (gameSelector d n (n+k)) ≤ 1 / (2:ℝ)^k := by
  classical
  have sub : NormalGame.bad (gameSelector d n (n+k)) ⊆ badPrefix d n k := by
    intro Y hY
    by_contra hn
    have hg : Y.map (parity d) ∉ badDesigns n (n+k) := by simpa [badPrefix] using hn
    have len := selected_length _ (good_injective _ hg)
    simp [NormalGame.bad, gameSelector,len] at hY
  unfold NormalGame.abort
  have pop : (0:ℝ) < Fintype.card (NormalGame.Mtx (RingQ d) (n+k) n) := by
    exact_mod_cast Fintype.card_pos
  apply (div_le_div_iff₀ pop (pow_pos (by norm_num) k)).mpr
  rw [one_mul]
  exact_mod_cast (Nat.mul_le_mul_right (2^k) (Finset.card_le_card sub)).trans
    (prefix_failure_count d n k)

theorem algorithm_theorem4 {m n : Nat} (d k : Nat) (χ : PMF (RingQ d))
    (test : NormalGame.Mtx (RingQ d) m n × NormalGame.Col (RingQ d) m → PMF Bool) :
    let B := NormalGame.reduce (gameSelector d n (n+k)) test
    |Hybrid.win (NormalGame.normalReal χ test) - Hybrid.win (NormalGame.normalIdeal test)| ≤
      |Hybrid.win (NormalGame.sourceReal χ B) - Hybrid.win (NormalGame.sourceIdeal B)| +
        1 / (2:ℝ)^k :=
  (NormalGame.reduction_bound χ (gameSelector d n (n+k)) test).trans
    (add_le_add le_rfl (algorithm_abort d n k))

/-! Instrument the algorithm with exact counts of row multiply-subtractions
and pivot-column tests. Each row multiply-subtraction materializes n scalar
multiplications and n scalar subtractions. These counts exclude allocation,
index arithmetic and the later inverse over the larger ring. -/

private def residualCounted : List (Step n t) → Vec n → Vec n × Nat
  | [],x => (x,0)
  | b::bs,x =>
    let (z,k) := residualCounted bs x
    (storeRow (z - z b.column • b.row), k+1)

private theorem residual_count (s : List (Step n t)) (x : Vec n) :
    residualCounted s x = (residual s x,s.length) := by
  induction s with
  | nil => rfl
  | cons b bs ih => simp [residualCounted,ih,residual]

private def scan (x : Vec n) : List (Fin n) → Option (Fin n) × Nat
  | [] => (none,0)
  | j::js =>
    if x j ≠ 0 then (some j,1)
    else let (p,k) := scan x js; (p,k+1)

private theorem scan_spec (x : Vec n) (l : List (Fin n)) :
    (scan x l).1 = l.find? (fun j => decide (x j ≠ 0)) ∧ (scan x l).2 ≤ l.length := by
  induction l with
  | nil => simp [scan]
  | cons j l ih =>
    by_cases h : x j ≠ 0
    · simp [scan,List.find?,h]
    · simp [scan,List.find?,h,ih.1,ih.2]

structure Counted (n t : Nat) where
  rows : List (Step n t)
  rowOps : Nat
  bitTests : Nat

def runCounted (A : Design n t) : List (Fin t) → Counted n t
  | [] => ⟨[],0,0⟩
  | i::is =>
    let old := runCounted A is
    let (v,k) := residualCounted old.rows (A i)
    let (column,tests) := scan v (List.finRange n)
    let rows := match column with
      | none => old.rows
      | some j => ⟨i,j,v⟩ :: old.rows
    ⟨rows,old.rowOps+k,old.bitTests+tests⟩

theorem run_length_le (A : Design n t) (slots : List (Fin t)) : (run A slots).length ≤ n := by
  have h := (run_valid A slots).independent.fintype_card_le_finrank
  simpa only [Vec,Module.finrank_pi,Fintype.card_fin] using h

theorem counted_spec (A : Design n t) (slots : List (Fin t)) :
    (runCounted A slots).rows = run A slots ∧
    (runCounted A slots).rowOps ≤ slots.length*n ∧
    (runCounted A slots).bitTests ≤ slots.length*n := by
  induction slots with
  | nil => simp [runCounted,run]
  | cons i is ih =>
    obtain ⟨eq,ops,tests⟩ := ih
    have spec := scan_spec (residual (run A is) (A i)) (List.finRange n)
    simp only [List.length_finRange] at spec
    simp only [runCounted,eq,residual_count,List.length_cons,Nat.succ_mul,run,extend]
    simp only [firstOne, spec.1]
    exact ⟨trivial, Nat.add_le_add ops (run_length_le A is), Nat.add_le_add tests spec.2⟩

theorem operation_bound (A : Design n t) :
    let count := runCounted A (List.finRange t)
    count.rows = selected A ∧ count.rowOps ≤ t*n ∧ count.bitTests ≤ t*n ∧
      count.rowOps*n ≤ t*n*n := by
  obtain ⟨eq,ops,tests⟩ := counted_spec A (List.finRange t)
  rw [List.length_finRange] at ops tests
  exact ⟨eq,ops,tests,Nat.mul_le_mul_right n ops⟩

/-- A full set of independent square input rows eliminates every target row. -/
theorem residual_zero_of_unit (A : Design n n) (h : IsUnit A) (x : Vec n) :
    residual (selected A) x = 0 := by
  have rows := Matrix.linearIndependent_rows_iff_isUnit.mpr h
  have rank := linearIndependent_iff_card_eq_finrank_span.mp rows
  have all : Submodule.span F (Set.range A.row) = ⊤ := by
    apply Submodule.eq_top_of_finrank_eq
    rw [Module.finrank_pi]
    exact rank.symm
  rw [residual_eq, ← LinearMap.mem_ker, selected, (run_valid A _).ker_eq]
  rw [← selected, selected_span, all]
  trivial

end Frodo.Security.NormalForm.PivotAlgorithm

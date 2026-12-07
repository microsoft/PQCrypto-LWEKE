import SecurityProofs.Quantum.ExtractSelected
import SecurityProofs.Quantum.ExtractTransparency

/-! Measuring a predicate of one addressed oracle value after decompression
of the entire database. The other cells can be traced in their original
compressed basis even when the input and visible registers are entangled. -/
namespace Frodo.Security.QuantumExtract.Spectral
open Function QuantumExtract
open private QuantumExtract.switch_acts from SecurityProofs.Quantum.ExtractTransform
open private QuantumExtract.splitAt from SecurityProofs.Quantum.ExtractTransparency
open private QuantumExtract.complement from SecurityProofs.Quantum.ExtractSelected
open scoped Classical
noncomputable section
variable {X Y Z : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z]
set_option linter.unusedSectionVars false

def slice (v : Amplitudes X Y Z) (x : X) (r : {i : X // i ≠ x} → Option Y) (z : Z) : Cell Y :=
  (WithLp.equiv 2 _).symm fun o => v (table ⟨x,r⟩ o) z

def filterCell (P : Option Y → Bool) (v : Cell Y) : Cell Y :=
  (WithLp.equiv 2 _).symm fun o => if P o then v o else 0

private def select (x : X) (P : Option Y → Bool) (v : Amplitudes X Y Z) : Amplitudes X Y Z :=
  fun db z => if P (db x) then v db z else 0

private theorem outside (j x : X) (hj : j ≠ x) (P : Option Y → Bool) (v : Amplitudes X Y Z) :
    select x P (switch j v) = switch j (select x P v) := by
  funext db z
  cases e : P (db x) <;> simp [select,switch,update_of_ne hj.symm,e]

private theorem mask_rest (xs : List X) (x : X) (miss : x ∉ xs) (P : Option Y → Bool) (v : Amplitudes X Y Z) :
    select x P (basisChange xs v) = basisChange xs (select x P v) := by
  induction xs with
  | nil => rfl
  | cons j js ih =>
    simp only [List.mem_cons,not_or] at miss
    rw [basisChange,outside j x (Ne.symm miss.1),ih miss.2,basisChange]

private theorem erase_order (xs : List X) (x : X) (mem : x ∈ xs) (v : Amplitudes X Y Z) :
    basisChange xs v = basisChange (xs.erase x) (switch x v) := by
  induction xs with
  | nil => cases mem
  | cons j js ih =>
    rcases List.mem_cons.mp mem with h | h
    · subst j; simp only [List.erase_cons_head,basisChange,basisChange_switch]
    · by_cases e : j=x
      · subst j; simp only [List.erase_cons_head,basisChange,basisChange_switch]
      · rw [List.erase_cons_tail (by simpa using e), basisChange,ih h,basisChange]

private theorem selected_mass (x : X) (P : Option Y → Bool) (v : Amplitudes X Y Z) (z : Z) :
    (∑ db, if P (db x) then ‖v db z‖^2 else 0) = ∑ db, ‖select x P v db z‖^2 :=
  Finset.sum_congr rfl fun db _ => by cases e : P (db x) <;> simp [select,e]

private theorem switch_slice (x : X) (r : {i : X // i ≠ x} → Option Y) (o : Option Y) (v : Amplitudes X Y Z) (z : Z) :
    switch x v (table ⟨x,r⟩ o) z = decompress Y (slice v x r z) o := by
  have upd (a : Option Y) : update (table ⟨x,r⟩ o) x a = table ⟨x,r⟩ a := by
    funext i
    by_cases hi : i=x
    · subst i; simp [table,update_self]
    · simp [table,update_of_ne hi,hi]
  rw [QuantumExtract.switch_acts]
  simp only [upd]
  have here : table ⟨x,r⟩ o x = o := by simp [table]
  rw [here]; rfl

/-- Project a single true oracle value at fixed visible coordinates.
All untouched cells in the right-hand sum are still compressed. -/
theorem cell_marginal (xs : List X) (nd : xs.Nodup) (x : X) (mem : x ∈ xs)
    (P : Option Y → Bool) (v : Amplitudes X Y Z) (z : Z) :
    (∑ db, if P (db x) then ‖basisChange xs v db z‖^2 else 0) =
      ∑ r : {i : X // i ≠ x} → Option Y, ‖filterCell P (decompress Y (slice v x r z))‖^2 := by
  rw [selected_mass,erase_order xs x mem,mask_rest _ _ (List.Nodup.not_mem_erase nd),marginal,←selected_mass]
  rw [←(QuantumExtract.splitAt x).sum_comp (fun db => if P (db x) then ‖switch x v db z‖^2 else 0)]
  rw [Fintype.sum_prod_type]
  apply Finset.sum_congr rfl
  intro r _
  rw [PiLp.norm_sq_eq_of_L2 (fun _ : Option Y => ℂ)]
  apply Finset.sum_congr rfl
  intro o _
  change (if P (table ⟨x,r⟩ o x) then ‖switch x v (table ⟨x,r⟩ o) z‖^2 else 0) = _
  rw [switch_slice]
  cases h : P o <;> simp [table,filterCell,h]

theorem hit_marginal (xs : List X) (nd : xs.Nodup) (x : X) (mem : x ∈ xs)
    (S : Finset Y) (v : Amplitudes X Y Z) (z : Z) :
    (∑ db, if inFiber S (db x) then ‖basisChange xs v db z‖^2 else 0) =
      ∑ r : {i : X // i ≠ x} → Option Y, ‖verifyCell S (slice v x r z)‖^2 := by
  rw [cell_marginal xs nd x mem]
  apply Finset.sum_congr rfl
  intro r _
  simp only [verifyCell,LinearIsometryEquiv.norm_map]
  have eq (u : Cell Y) : filterCell (inFiber S) u = project S u := by
    ext o
    cases o <;> simp [inFiber,filterCell,project]
  rw [eq]

theorem reject_marginal (xs : List X) (nd : xs.Nodup) (x : X) (mem : x ∈ xs)
    (S : Finset Y) (v : Amplitudes X Y Z) (z : Z) :
    (∑ db, if !(inFiber S (db x)) then ‖basisChange xs v db z‖^2 else 0) =
      ∑ r : {i : X // i ≠ x} → Option Y, ‖rejectCell S (slice v x r z)‖^2 := by
  rw [cell_marginal xs nd x mem (fun o => !(inFiber S o))]
  apply Finset.sum_congr rfl
  intro r _
  simp only [rejectCell,LinearIsometryEquiv.norm_map]
  have eq (u : Cell Y) : filterCell (fun o => !inFiber S o) u = QuantumExtract.complement S u := by
    ext o
    cases o with
    | none => simp [inFiber,filterCell,QuantumExtract.complement,project]
    | some y => by_cases hy : y ∈ S <;> simp [inFiber,filterCell,QuantumExtract.complement,project,hy]
  rw [eq]

/-- Squared mass of extracting an address and then rejecting its fully
decompressed value, summed over all recorded addresses. -/
theorem full_stale (xs : List X) (nd : xs.Nodup) (complete : ∀ x, x ∈ xs)
    (S : Z → X → Finset Y) (v : Amplitudes X Y Z) :
    (∑ z, ∑ x, ∑ db, if !(inFiber (S z x) (db x)) then
      ‖basisChange xs (chosen S v x) db z‖^2 else 0) = falsePositive S v := by
  unfold falsePositive
  apply Finset.sum_congr rfl
  intro z _
  rw [Fintype.sum_sigma]
  apply Finset.sum_congr rfl
  intro x _
  exact reject_marginal xs nd x (complete x) (S z x) (chosen S v x) z

/-- Branch on which no compressed database entry matches the visible target. -/
def noneBranch (S : Z → X → Finset Y) (v : Amplitudes X Y Z) : Amplitudes X Y Z :=
  fun db z => if extraction (S z) db = none then v db z else 0

theorem slice_mass (v : Amplitudes X Y Z) (x : X) (z : Z) :
    ∑ r : {i : X // i ≠ x} → Option Y, ‖slice v x r z‖^2 = ∑ db, ‖v db z‖^2 := by
  rw [←(QuantumExtract.splitAt x).sum_comp (fun db => ‖v db z‖^2),Fintype.sum_prod_type]
  apply Finset.sum_congr rfl
  intro r _
  exact PiLp.norm_sq_eq_of_L2 (fun _ : Option Y => ℂ) (slice v x r z)

/-- True verification at an address controlled by the visible register,
after extracting no match. The full table and workspace may be entangled. -/
theorem full_miss (xs : List X) (nd : xs.Nodup) (complete : ∀ x, x ∈ xs)
    (S : Z → X → Finset Y) (addr : Z → X) (ε : ℝ)
    (cap : ∀ z x, (S z x).card / (Fintype.card Y : ℝ) ≤ ε) (v : Amplitudes X Y Z) :
    (∑ z, ∑ db, if inFiber (S z (addr z)) (db (addr z)) then
      ‖basisChange xs (noneBranch S v) db z‖^2 else 0) ≤ 2*ε*bornWeight v := by
  rw [bornWeight,Finset.mul_sum]
  apply Finset.sum_le_sum
  intro z _
  rw [hit_marginal xs nd _ (complete _),←slice_mass v (addr z) z,Finset.mul_sum]
  apply Finset.sum_le_sum
  intro r _
  let b : Block X Y := ⟨addr z,r⟩
  exact (miss_then_verify_cell (S z) b (slice v (addr z) r z)).trans
    (mul_le_mul_of_nonneg_right (mul_le_mul_of_nonneg_left (cap z (addr z)) (by norm_num))
      (sq_nonneg _))

theorem none_idempotent (S : Z → X → Finset Y) (v : Amplitudes X Y Z) :
    noneBranch S (noneBranch S v) = noneBranch S v := by
  funext db z
  by_cases h : extraction (S z) db = none <;> simp [noneBranch,h]

theorem partition_weight (S : Z → X → Finset Y) (v : Amplitudes X Y Z) :
    bornWeight (noneBranch S v) + selectedWeight S v = bornWeight v := by
  rw [bornWeight,selectedWeight,bornWeight,←Finset.sum_add_distrib]
  apply Finset.sum_congr rfl
  intro z _
  rw [←Finset.sum_add_distrib]
  apply Finset.sum_congr rfl
  intro db _
  cases h : extraction (S z) db <;> simp [noneBranch,h]

/-- Joint mass of the two disagreeing verification flags. The miss and
selected outcomes of extraction partition the input Born weight. -/
theorem full_miss_add_stale (xs : List X) (nd : xs.Nodup) (complete : ∀ x, x ∈ xs)
    (S : Z → X → Finset Y) (addr : Z → X) (ε : ℝ)
    (cap : ∀ z x, (S z x).card / (Fintype.card Y : ℝ) ≤ ε) (v : Amplitudes X Y Z) :
    (∑ z, ∑ db, if inFiber (S z (addr z)) (db (addr z)) then
      ‖basisChange xs (noneBranch S v) db z‖^2 else 0) +
    (∑ z, ∑ x, ∑ db, if !(inFiber (S z x) (db x)) then
      ‖basisChange xs (chosen S v x) db z‖^2 else 0) ≤ 2*ε*bornWeight v := by
  have miss := full_miss xs nd complete S addr ε cap (noneBranch S v)
  rw [none_idempotent] at miss
  rw [full_stale xs nd complete S v]
  simpa only [←mul_add,partition_weight] using
    add_le_add miss (selected_false_positive S ε cap v)

end
end Frodo.Security.QuantumExtract.Spectral

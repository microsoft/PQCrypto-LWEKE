import SecurityProofs.Quantum.Figure5.MeasuredCompileQuery

/-! Fresh challenge addresses in a compressed table. Only occupied cells
outside the already issued addresses count towards the public query budget.
The next embedding and the excluded set can depend on the entire history. -/
namespace Frodo.Security.QuantumPuncture.Rewind.Sparse
open QuantumChallengeCell Finset
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 600000
set_option maxRecDepth 6000
set_option synthInstance.maxSize 2000
variable {A X Y Z H : Type} [Fintype A] [Fintype X] [Fintype Y] [Nonempty Y]
  [Fintype Z] [Fintype H] {q N : ℕ}

def live (D : Finset X) (db : DB X Y) : Finset X :=
  univ.filter fun x => x ∉ D ∧ db x ≠ none

def supported (D : Finset X) (q : ℕ) (v : State (Z × DB X Y)) : Prop :=
  ∀ db z, q < (live D db).card → v (z,db) = 0

/-- For a public key p use the embedding (m,s) ↦ (p,m,s). -/
def available (a : A ↪ X) (D : Finset X) : Finset A :=
  univ.filter fun i => a i ∉ D

theorem remaining (a : A ↪ X) (D : Finset X) (prior : D.card < N) :
    (Fintype.card A : ℝ) - N + 1 ≤ (available a D).card := by
  have inc : (univ.filter fun i => a i ∈ D).card ≤ D.card :=
    card_le_card_of_injOn a (fun _ hi => (mem_filter.mp hi).2) a.injective.injOn
  have split := card_filter_add_card_filter_not (s := univ) (fun i => a i ∈ D)
  rw [card_univ] at split
  have bound : Fintype.card A + 1 ≤ (available a D).card + N := by
    unfold available
    omega
  have h : (Fintype.card A : ℝ) + 1 ≤ (available a D).card + (N : ℝ) := by
    exact_mod_cast bound
  linarith

theorem sum_occupied (a : A ↪ X) (D : Finset X) (v : State (Z × DB X Y))
    (sparse : supported D q v) :
    ∑ i ∈ available a D, ‖occupied (a i) v‖^2 ≤ (q : ℝ) * ‖v‖^2 := by
  simp only [PiLp.norm_sq_eq_of_L2, mul_sum]
  rw [sum_comm]
  apply sum_le_sum
  rintro ⟨z,db⟩ _
  let hit := (available a D).filter fun i => db (a i) ≠ none
  have inc : hit.card ≤ (live D db).card := by
    apply card_le_card_of_injOn a _ a.injective.injOn
    intro i hi
    obtain ⟨ok, occ⟩ := mem_filter.mp hi
    exact mem_filter.mpr ⟨mem_univ _, (mem_filter.mp ok).2, occ⟩
  have sum : (∑ i ∈ available a D, ‖occupied (a i) v (z,db)‖^2) =
      hit.card * ‖v (z,db)‖^2 := by
    rw [← nsmul_eq_mul, ← sum_const]
    unfold hit
    rw [sum_filter]
    apply sum_congr rfl
    intro i _
    by_cases e : db (a i) = none <;> simp [occupied,e]
  rw [sum]
  by_cases small : (live D db).card ≤ q
  · exact mul_le_mul_of_nonneg_right (by exact_mod_cast inc.trans small) (sq_nonneg _)
  · simp [sparse db z (lt_of_not_ge small)]

theorem occupied_mean (a : A ↪ X) (D : Finset X) (v : State (Z × DB X Y))
    (sparse : supported D q v) (prior : D.card < N) (fit : N ≤ Fintype.card A) :
    (∑ i ∈ available a D, ‖occupied (a i) v‖^2) / (available a D).card ≤
      (q : ℝ) / ((Fintype.card A : ℝ) - N + 1) * ‖v‖^2 := by
  have pos : 0 < (Fintype.card A : ℝ) - N + 1 := by
    have h : (N : ℝ) ≤ Fintype.card A := by exact_mod_cast fit
    linarith
  rw [div_mul_eq_mul_div]
  exact (div_le_div_of_nonneg_right (sum_occupied a D v sparse) (Nat.cast_nonneg _)).trans
    (div_le_div_of_nonneg_left (by positivity) pos (remaining a D prior))

/-- Include the square root of the probability of drawing this fresh pair. -/
def weighted (a : A ↪ X) (D : Finset X) (f : A → ℝ) (i : A) : ℝ :=
  if i ∈ available a D then f i / Real.sqrt (available a D).card else 0

theorem weighted_sum (a : A ↪ X) (D : Finset X) (f : A → ℝ) :
    ∑ i, (weighted a D f i)^2 = (∑ i ∈ available a D, f i^2) / (available a D).card := by
  rw [sum_div]
  rw [← univ_inter (available a D), ← filter_mem_eq_inter, sum_filter]
  apply sum_congr rfl
  intro i _
  by_cases hi : i ∈ available a D <;> simp [weighted,hi,div_pow,Real.sq_sqrt]

theorem occupied_histories (a : H → A ↪ X) (D : H → Finset X) (v : H → State (Z × DB X Y))
    (sparse : ∀ i, supported (D i) q (v i)) (prior : ∀ i, (D i).card < N)
    (fit : N ≤ Fintype.card A) (total : ∑ i, ‖v i‖^2 ≤ 1) :
    (∑ t : H × A, (weighted (a t.1) (D t.1)
      (fun i => ‖occupied (a t.1 i) (v t.1)‖) t.2)^2) ≤
      (q : ℝ) / ((Fintype.card A : ℝ) - N + 1) := by
  rw [Fintype.sum_prod_type]
  simp_rw [weighted_sum]
  apply (sum_le_sum (fun i _ => occupied_mean (a i) (D i) (v i) (sparse i) (prior i) fit)).trans
  rw [← mul_sum]
  have h : (N : ℝ) ≤ Fintype.card A := by exact_mod_cast fit
  exact mul_le_of_le_one_right (div_nonneg (Nat.cast_nonneg _) (by linarith)) total

theorem total_histories (a : H → A ↪ X) (D : H → Finset X) (v : H → State (Z × DB X Y))
    (total : ∑ i, ‖v i‖^2 ≤ 1) :
    (∑ t : H × A, (weighted (a t.1) (D t.1) (fun _ => ‖v t.1‖) t.2)^2) ≤ 1 := by
  rw [Fintype.sum_prod_type]
  simp_rw [weighted_sum, sum_const, nsmul_eq_mul]
  apply le_trans _ total
  apply sum_le_sum
  intro i _
  by_cases empty : (available (a i) (D i)).card = 0
  · simp [empty, sq_nonneg]
  · rw [mul_div_cancel_left₀ _ (Nat.cast_ne_zero.mpr empty)]

section Support

variable {D : Finset X} {v : State (Z × DB X Y)}

open private QuantumDecapInstrument.Sequence.atTable from SecurityProofs.Quantum.DecapCircuit

theorem supported.compute (h : supported D q v) (U : Unitary Z) :
    supported D q (QuantumDecapInstrument.Sequence.compute U v) := by
  intro db z big
  have vanish : QuantumDecapInstrument.Sequence.atTable v db = 0 := by
    ext i
    exact h db i big
  simp [QuantumDecapInstrument.Sequence.compute, vanish]

theorem initial (ψ : State Z) : supported (∅ : Finset X) 0 (emptyInit (Y := Y) ψ) := by
  intro db z large
  have ne : db ≠ fun _ => none := by
    intro e
    simp [e, live] at large
  simp [emptyInit, ne]

private theorem live_mem {db : DB X Y} {x : X} :
    x ∈ live D db ↔ x ∉ D ∧ db x ≠ none := by simp [live]

private theorem mark_update (D : Finset X) (db : DB X Y) (x : X) (o : Option Y) :
    live (insert x D) db ⊆ live D (Function.update db x o) := by
  intro j hj
  obtain ⟨off, occ⟩ := live_mem.mp hj
  rw [mem_insert, not_or] at off
  exact live_mem.mpr ⟨off.2, by rwa [Function.update_of_ne off.1]⟩

private theorem one_update [DecidableEq X] (D : Finset X) (db : DB X Y) (x : X) (o : Option Y) :
    (live D db).card ≤ (live D (Function.update db x o)).card + 1 := by
  apply le_trans _ (card_insert_le x _)
  apply card_le_card
  intro j hj
  obtain ⟨off, occ⟩ := live_mem.mp hj
  by_cases e : j = x
  · exact mem_insert.mpr (Or.inl e)
  · exact mem_insert_of_mem (live_mem.mpr ⟨off, by rwa [Function.update_of_ne e]⟩)

/-- A public query can introduce at most one additional occupied cell,
even if its address is in superposition. -/
theorem supported.query [LinearOrder X] (h : supported D q v)
    (P : QuantumDecapInstrument.Sequence.Port X Y Z) :
    supported D (q+1) (Figure5MeasuredCompiler.compressedRead P v) := by
  intro db z big
  rw [Figure5MeasuredCompiler.compressedRead_sum]
  have hz (o : Option Y) (z' : Z) : v (z',Function.update db (P.address z) o) = 0 := by
    apply h
    have bound := one_update D db (P.address z) o
    omega
  simp only [hz,mul_zero,sum_const_zero]

/-- Each branch of the first-match extractor is diagonal in the database. -/
theorem supported.extract [LinearOrder X] (h : supported D q v)
    (S : Z → X → Finset Y) (t : Option X) :
    supported D q ((WithLp.equiv 2 _).symm (fun ⟨z,db⟩ =>
      QuantumDecapInstrument.recordBranch S (fun d w => v (w,d)) t db z)) := by
  intro db z big
  simp [QuantumDecapInstrument.recordBranch, h db z big]

theorem supported.switch (h : supported D q v) (x : X) :
    supported (insert x D) q (switchCell x v) := by
  intro db z big
  rw [switchCell,act_apply,cellGate_at]
  apply sum_eq_zero
  intro o _
  simp only [WithLp.equiv_symm_apply, PiLp.toLp_apply, h _ z (big.trans_le (card_le_card (mark_update D db x o))),
    mul_zero]

/-- The substitute challenge samples a label and exchanges it with the blank. -/
theorem supported.substitute (h : supported D q v) (x : X) (y : Y) :
    supported (insert x D) q (sampleFrame x y v) := by
  intro db z big
  rw [sampleFrame, PiLp.smul_apply, frame_at]
  have zero : v (z,swapDB x y db) = 0 :=
    h _ z (big.trans_le (card_le_card (mark_update D db x _)))
  rw [zero,smul_zero]

/-- The honest challenge reads a decompressed blank as the initial answer
symbol. It only updates the newly issued address. -/
theorem supported.honest (h : supported D q v) (x : X) (zero y : Y) :
    supported (insert x D) q (switchCell x ((WithLp.equiv 2 _).symm (fun ⟨z,db⟩ =>
      if (db x).getD zero = y then switchCell x v (z,db) else 0))) := by
  rw [← insert_idem x D]
  apply supported.switch
  intro db z big
  simp [(h.switch x) db z big]
end Support

end
end Frodo.Security.QuantumPuncture.Rewind.Sparse

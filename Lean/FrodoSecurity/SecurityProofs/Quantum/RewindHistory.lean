import SecurityProofs.Quantum.RewindSparse
import SecurityProofs.Quantum.RewindCell

/-! Split the table at a fresh challenge address. The spectator index
retains the prior history, the new pair, the workspace basis and all other
cells. This supplies the mass and occupied-mass inputs to the read bound. -/
namespace Frodo.Security.QuantumPuncture.Rewind.Sparse
open QuantumChallengeCell QuantumExtract Finset
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 600000
set_option maxRecDepth 6000
set_option synthInstance.maxSize 2000
variable {A X Y Z H : Type} [Fintype A] [Fintype X] [Fintype Y] [Nonempty Y]
  [Fintype Z] [Fintype H] {q N : ℕ}

abbrev Rest (Y Z : Type) (x : X) := Z × ({j : X // j ≠ x} → Option Y)

def slice (x : X) (v : State (Z × DB X Y)) (k : Rest Y Z x) : Cell Y :=
  (WithLp.equiv 2 _).symm fun o => v (k.1,dbSplit x (k.2,o))

theorem slices (x : X) (v : State (Z × DB X Y)) :
    ∑ k, ‖slice x v k‖^2 = ‖v‖^2 := by
  simp only [PiLp.norm_sq_eq_of_L2, Fintype.sum_prod_type]
  apply sum_congr rfl
  intro z _
  have eq := Equiv.sum_comp (dbSplit (Y := Y) x) (fun db => ‖v (z,db)‖^2)
  rw [Fintype.sum_prod_type] at eq
  exact eq

theorem occupied_slice (x : X) (v : State (Z × DB X Y)) (k : Rest Y Z x) :
    CellRead.occupied (slice x v k) = slice x (occupied x v) k := by
  ext o
  simp [CellRead.occupied, keep, slice, occupied, dbSplit]

abbrev Spectator (Y Z : Type) (a : H → A ↪ X) :=
  Σ t : H × A, Rest Y Z (a t.1 t.2)

def cells (a : H → A ↪ X) (D : H → Finset X) (v : H → State (Z × DB X Y))
    (k : Spectator Y Z a) : Cell Y :=
  let i := k.1.1
  let j := k.1.2
  if j ∈ available (a i) (D i) then
    ((Real.sqrt (available (a i) (D i)).card)⁻¹ : ℝ) • slice (a i j) (v i) k.2
  else 0

theorem cells_sum (a : H → A ↪ X) (D : H → Finset X) (v : H → State (Z × DB X Y)) :
    ∑ k, ‖cells a D v k‖^2 =
      ∑ t : H × A, (weighted (a t.1) (D t.1) (fun _ => ‖v t.1‖) t.2)^2 := by
  rw [Fintype.sum_sigma]
  apply sum_congr rfl
  rintro ⟨i,j⟩ _
  by_cases ok : j ∈ available (a i) (D i)
  · simp only [cells, weighted, ok, ite_true, norm_smul, Real.norm_eq_abs, mul_pow,
      sq_abs, ← mul_sum, slices, div_eq_inv_mul]
  · simp [cells, weighted, ok]

theorem cells_occupied (a : H → A ↪ X) (D : H → Finset X) (v : H → State (Z × DB X Y)) :
    ∑ k, ‖CellRead.occupied (cells a D v k)‖^2 =
      ∑ t : H × A, (weighted (a t.1) (D t.1)
        (fun j => ‖occupied (a t.1 j) (v t.1)‖) t.2)^2 := by
  have smul (r : ℝ) (u : Cell Y) :
      CellRead.occupied (r • u) = r • CellRead.occupied u := by
    ext o
    cases o <;> simp [CellRead.occupied, keep]
  have zero : CellRead.occupied (0 : Cell Y) = 0 := by
    ext o
    simp [CellRead.occupied, keep]
  rw [Fintype.sum_sigma]
  apply sum_congr rfl
  rintro ⟨i,j⟩ _
  by_cases ok : j ∈ available (a i) (D i)
  · simp only [cells, weighted, ok, ite_true, smul, occupied_slice, norm_smul,
      Real.norm_eq_abs, mul_pow, sq_abs, ← mul_sum, slices, div_eq_inv_mul]
  · simp [cells, weighted, ok, zero]

theorem slice_overlap (x : X) (v w : State (Z × DB X Y)) :
    ∑ k, overlap (slice x v k) (slice x w k) = overlap v w := by
  simp only [overlap, PiLp.inner_apply, Complex.re_sum, Fintype.sum_prod_type]
  apply sum_congr rfl
  intro z _
  have eq := Equiv.sum_comp (dbSplit (Y := Y) x) (fun db =>
    (inner (𝕜 := ℂ) (v (z,db)) (w (z,db))).re)
  rw [Fintype.sum_prod_type] at eq
  exact eq

private theorem scale_overlap (r : ℝ) (v w : Cell Y) :
    overlap (r • v) (r • w) = r^2 * overlap v w := by
  unfold overlap
  rw [← Complex.coe_smul, ← Complex.coe_smul, inner_smul_left, inner_smul_right]
  simp [sq,mul_assoc]

/-- Recording the new pair and changing coordinates preserve the incoming
overlap, even for history-dependent choices of the next public key. -/
theorem cells_overlap (a : H → A ↪ X) (D : H → Finset X)
    (v w : H → State (Z × DB X Y))
    (prior : ∀ i, (D i).card < N) (fit : N ≤ Fintype.card A) :
    ∑ k, overlap (cells a D v k) (cells a D w k) = ∑ i, overlap (v i) (w i) := by
  rw [Fintype.sum_sigma,Fintype.sum_prod_type]
  apply sum_congr rfl
  intro i _
  have pos : 0 < ((available (a i) (D i)).card : ℝ) := by
    have h : (N : ℝ) ≤ Fintype.card A := by exact_mod_cast fit
    linarith [remaining (a i) (D i) (prior i)]
  let n : ℝ := (available (a i) (D i)).card
  calc
    _ = ∑ j ∈ available (a i) (D i), n⁻¹ * overlap (v i) (w i) := by
      rw [← univ_inter (available (a i) (D i)), ← filter_mem_eq_inter, sum_filter]
      apply sum_congr rfl
      intro j _
      by_cases ok : j ∈ available (a i) (D i)
      · simp only [cells, ok, ite_true, scale_overlap, ← mul_sum, slice_overlap,
          inv_pow, Real.sq_sqrt (Nat.cast_nonneg _), n]
      · simp [cells, ok, overlap]
    _ = _ := by
      rw [sum_const,nsmul_eq_mul,← mul_assoc, mul_inv_cancel₀ pos.ne', one_mul]

/-- One adaptive issuance, for arbitrary subnormalized pre-read states on
the two sides of the comparison. -/
def readStep (z : Y) (a : H → A ↪ X) (D : H → Finset X)
    (v w : H → State (Z × DB X Y)) (small : CellRead.weight Y ≤ 1/2)
    (prior : ∀ i, (D i).card < N) (fit : N ≤ Fintype.card A)
    (sv : ∀ i, supported (D i) q (v i)) (sw : ∀ i, supported (D i) q (w i))
    (tv : ∑ i, ‖v i‖^2 ≤ 1) (tw : ∑ i, ‖w i‖^2 ≤ 1) :
    ReadStep (Spectator Y Z a) (CellRead.weight Y)
      ((q : ℝ) / ((Fintype.card A : ℝ) - N + 1))
      ((∑ k, overlap (cells a D v k) (cells a D w k)) -
        ∑ k, ∑ r, overlap (CellRead.substitute r (cells a D v k))
          (CellRead.honest z r (cells a D w k))) :=
  CellRead.readStep z (cells a D v) (cells a D w) _ small
    ((cells_sum a D v).trans_le (total_histories a D v tv))
    ((cells_sum a D w).trans_le (total_histories a D w tw))
    ((cells_occupied a D v).trans_le (occupied_histories a D v sv prior fit tv))
    ((cells_occupied a D w).trans_le (occupied_histories a D w sw prior fit tw))

theorem read_loss (z : Y) (a : H → A ↪ X) (D : H → Finset X)
    (v w : H → State (Z × DB X Y)) (small : CellRead.weight Y ≤ 1/2)
    (prior : ∀ i, (D i).card < N) (fit : N ≤ Fintype.card A)
    (sv : ∀ i, supported (D i) q (v i)) (sw : ∀ i, supported (D i) q (w i))
    (tv : ∑ i, ‖v i‖^2 ≤ 1) (tw : ∑ i, ‖w i‖^2 ≤ 1) :
    (∑ i, overlap (v i) (w i)) -
      (∑ k, ∑ r, overlap (CellRead.substitute r (cells a D v k))
        (CellRead.honest z r (cells a D w k))) ≤
      5/2 * CellRead.weight Y ^ 2 + 2 * ((q : ℝ) / ((Fintype.card A : ℝ) - N + 1)) := by
  rw [← cells_overlap a D v w prior fit]
  exact (readStep z a D v w small prior fit sv sw tv tw).bound CellRead.nonneg small

end
end Frodo.Security.QuantumPuncture.Rewind.Sparse

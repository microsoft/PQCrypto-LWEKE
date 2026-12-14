import SecurityProofs.Quantum.RewindHistory
import SecurityProofs.Quantum.RewindLocal

/-! A single issuance on the full compressed database, including the
selection of an available address and the classical response record.
The estimate is homogeneous in the two incoming subnormalized states. -/
namespace Frodo.Security.QuantumPuncture.Rewind.Online
open QuantumChallengeCell QuantumExtract Finset
open private CellRead.basis from SecurityProofs.Quantum.RewindCell
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 350000
set_option maxRecDepth 5000
set_option synthInstance.maxSize 2000
variable {A X R Z : Type} [Fintype A] [Fintype X] [Fintype R] [Nonempty R] [Fintype Z]
  {q N : ℕ}

def honest (x : X) (z r : R) (v : State (Z × DB X R)) : State (Z × DB X R) :=
  switchCell x ((WithLp.equiv 2 _).symm (fun ⟨i,db⟩ =>
    if (db x).getD z = r then switchCell x v (i,db) else 0))

theorem support_swap {D : Finset X} {v : State (Z × DB X R)}
    (sv : Sparse.supported D q v) (x : X) (r : R) :
    Sparse.supported (insert x D) q (sampleFrame x r v) :=
  sv.substitute x r

theorem support_honest {D : Finset X} {v : State (Z × DB X R)}
    (sv : Sparse.supported D q v) (x : X) (z r : R) :
    Sparse.supported (insert x D) q (honest x z r v) :=
  sv.honest x z r

private theorem split_update (x : X) (d : {i : X // i ≠ x} → Option R) (o p : Option R) :
    Function.update (dbSplit x (d,o)) x p = dbSplit x (d,p) := by
  funext i
  by_cases h : i = x
  · subst i
    rw [Function.update_self]
    simp [dbSplit]
  · simp [dbSplit,h]

private theorem slice_switch (x : X) (v : State (Z × DB X R)) (k : Sparse.Rest R Z x) :
    Sparse.slice x (switchCell x v) k = decompress R (Sparse.slice x v k) := by
  ext o
  rw [matrix_action (decompress R)]
  simp only [Sparse.slice,WithLp.equiv_symm_apply, PiLp.toLp_apply,switchCell,act_apply,cellGate_at,split_update]
  simp [dbSplit]

private theorem slice_honest (x : X) (z r : R) (v : State (Z × DB X R)) (k : Sparse.Rest R Z x) :
    Sparse.slice x (honest x z r v) k = CellRead.honest z r (Sparse.slice x v k) := by
  rw [honest,slice_switch,CellRead.honest]
  apply congrArg (decompress R)
  rw [← slice_switch]
  ext o
  cases o with
  | none =>
    by_cases h : r = z
    · subst z
      simp [Sparse.slice,dbSplit,CellRead.basis,empty,PiLp.single_apply]
    · simp [Sparse.slice,dbSplit,CellRead.basis,PiLp.single_apply,h,Ne.symm h]
  | some p =>
    by_cases h : p = r
    · subst p
      by_cases hr : r = z <;>
        simp [Sparse.slice,dbSplit,CellRead.basis,empty,PiLp.single_apply,hr]
    · by_cases hr : r = z
      · subst z
        simp [Sparse.slice,dbSplit,CellRead.basis,empty,PiLp.single_apply,h,Ne.symm h]
      · simp [Sparse.slice,dbSplit,CellRead.basis,PiLp.single_apply,hr,h,Ne.symm h]

private theorem slice_swap (x : X) (r : R) (v : State (Z × DB X R)) (k : Sparse.Rest R Z x) :
    Sparse.slice x (sampleFrame x r v) k = CellRead.substitute r (Sparse.slice x v k) := by
  ext o
  change (amplitude R • frame x r v) (k.1,dbSplit x (k.2,o)) =
    amplitude R • v (k.1,dbSplit x (k.2,Equiv.swap none (some r) o))
  have eq : dbSplit x (k.2,o) x = o := by simp [dbSplit]
  rw [PiLp.smul_apply,frame_at,swapDB,split_update,eq]

theorem sum_honest (x : X) (z : R) (v : State (Z × DB X R)) :
    ∑ r, ‖honest x z r v‖^2 = ‖v‖^2 := by
  simp_rw [← Sparse.slices x, slice_honest]
  rw [sum_comm]
  simp_rw [CellRead.honest_norm]

theorem sum_swap (x : X) (v : State (Z × DB X R)) :
    ∑ r, ‖sampleFrame x r v‖^2 = ‖v‖^2 := by
  simp_rw [← Sparse.slices x, slice_swap]
  rw [sum_comm]
  simp_rw [CellRead.substitute_norm]

def alpha (R : Type) [Fintype R] (q N n : ℕ) : ℝ :=
  2 * CellRead.weight R ^ 2 + 5/2 * ((q:ℝ)/((n:ℝ)-N+1))

def beta (R : Type) [Fintype R] (q N n : ℕ) : ℝ :=
  3 * CellRead.weight R ^ 2 + 3/2 * ((q:ℝ)/((n:ℝ)-N+1))

private theorem slice_sub (x : X) (v w : State (Z × DB X R)) (k : Sparse.Rest R Z x) :
    Sparse.slice x (v-w) k = Sparse.slice x v k - Sparse.slice x w k := rfl

private theorem fixed_loss (x : X) (z : R) (v w : State (Z × DB X R))
    (small : CellRead.weight R ≤ 1/2) :
    (∑ r, ‖sampleFrame x r v - honest x z r w‖^2) ≤
      ‖v-w‖^2 + 2*CellRead.weight R^2*‖v‖^2 + 3*CellRead.weight R^2*‖w‖^2 +
        5/2*‖occupied x v‖^2 + 3/2*‖occupied x w‖^2 := by
  simp_rw [← Sparse.slices x,slice_sub,slice_swap,slice_honest,← Sparse.occupied_slice]
  rw [sum_comm]
  simp only [mul_sum, ← sum_add_distrib]
  exact sum_le_sum fun k _ => local_loss z _ _ small

/-- Draw a fresh pair uniformly among the remaining choices. Both
support bounds count only occupied cells outside issued addresses. -/
theorem one_loss (a : A ↪ X) (D : Finset X) (z : R) (v w : State (Z × DB X R))
    (sv : Sparse.supported D q v) (sw : Sparse.supported D q w)
    (prior : D.card < N) (fit : N ≤ Fintype.card A) (small : CellRead.weight R ≤ 1/2) :
    (∑ j ∈ Sparse.available a D, ∑ r, ‖sampleFrame (a j) r v - honest (a j) z r w‖^2) /
      (Sparse.available a D).card ≤ ‖v-w‖^2 +
      alpha R q N (Fintype.card A) * ‖v‖^2 + beta R q N (Fintype.card A) * ‖w‖^2 := by
  have pos : 0 < ((Sparse.available a D).card : ℝ) := by
    have h : (N:ℝ) ≤ Fintype.card A := by exact_mod_cast fit
    linarith [Sparse.remaining a D prior]
  apply (div_le_div_of_nonneg_right
    (sum_le_sum (s := Sparse.available a D) (fun i _ => fixed_loss (a i) z v w small))
    pos.le).trans
  simp only [sum_add_distrib, sum_const, nsmul_eq_mul, ← mul_sum, add_div,
    mul_div_cancel_left₀ _ pos.ne', mul_div_assoc]
  unfold alpha beta
  linarith only [Sparse.occupied_mean a D v sv prior fit, Sparse.occupied_mean a D w sw prior fit]

end
end Frodo.Security.QuantumPuncture.Rewind.Online

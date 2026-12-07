import SecurityProofs.Quantum.ChallengeRead
import SecurityProofs.Quantum.Figure5.QuantumCPA

/-! The honest read at a fresh hidden address in a nonempty compressed table.
The untouched component may be entangled with every other cell and with the
caller's workspace. Only occupation of the selected compressed cell changes
the comparison with an independent uniform draw. -/
namespace Frodo.Security.QuantumChallengeCell
open QuantumPuncture QuantumExtract
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 850000
set_option maxRecDepth 5500
variable {X Y Z : Type} [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z]

def vacant (x : X) (v : State (Z × DB X Y)) : State (Z × DB X Y) :=
  (WithLp.equiv 2 _).symm fun ⟨z,db⟩ => if db x=none then v (z,db) else 0

def occupied (x : X) (v : State (Z × DB X Y)) : State (Z × DB X Y) :=
  (WithLp.equiv 2 _).symm fun ⟨z,db⟩ => if db x=none then 0 else v (z,db)

/-- Sample the reported ordinary value independently, swap it into the
compressed reference table, and apply the exact cell-conditioning isometry. -/
def independent (x : X) (y : Y) (v : State (Z × DB X Y)) : State (Z × DB X Y) :=
  amplitude Y • switchCell x (frame x y v)

private theorem switch_vacant (x : X) (v : State (Z × DB X Y)) (z : Z) (db : DB X Y) :
    switchCell x (vacant x v) (z,db) =
      flat Y (db x) * v (z,Function.update db x none) := by
  rw [switchCell,act_apply,cellGate_at]
  simp only [WithLp.equiv_symm_apply,PiLp.toLp_apply,vacant,Function.update_self,mul_ite,mul_zero,Finset.sum_ite_eq',
    Finset.mem_univ,if_true]
  have col (o : Option Y) : matrixEntry (decompress Y) o none = flat Y o := by
    unfold matrixEntry
    rw [←decompress_empty]
    apply congrArg (fun w : Cell Y => decompress Y w o)
    ext i; simp [empty,PiLp.single_apply]
  rw [col]

theorem read_vacant (x : X) (y : Y) (v : State (Z × DB X Y)) :
    readBranch x y (vacant x v) = independent x y (vacant x v) := by
  unfold readBranch independent
  rw [←map_smul]
  apply congrArg (switchCell x)
  ext ⟨z,db⟩
  by_cases same : db x=some y
  · have reset : swapDB x y db = Function.update db x none := by simp [swapDB,same]
    change (if db x=some y then switchCell x (vacant x v) (z,db) else 0) = _
    rw [if_pos same,switch_vacant]
    simp [same,flat,amplitude,frame_at,reset,vacant,Function.update_self]
  · have still : swapDB x y db x ≠ none := by
      simp only [swapDB,Function.update_self]
      intro e
      have := congrArg (Equiv.swap none (some y)) e
      exact same (by simpa using this)
    simp [selectOutcome,same,frame_at,vacant,still]

private theorem decompose_cell (x : X) (v : State (Z × DB X Y)) :
    v=vacant x v+occupied x v := by
  ext ⟨z,db⟩; by_cases e : db x=none <;> simp [vacant,occupied,e]

private theorem read_add (x : X) (y : Y) (u v : State (Z × DB X Y)) :
    readBranch x y (u+v)=readBranch x y u+readBranch x y v := by
  have add (a b : State (Z × DB X Y)) : selectOutcome x y (a+b) = selectOutcome x y a+selectOutcome x y b := by
    ext ⟨z,db⟩; by_cases e : db x=some y <;> simp [selectOutcome,e]
  simp only [readBranch,map_add,add]

private theorem read_total (x : X) (v : State (Z × DB X Y)) : ∑ y, ‖readBranch x y v‖^2 ≤ ‖v‖^2 := by
  let u := switchCell x v
  have each (a : Z × DB X Y) : (∑ y, ‖selectOutcome x y u a‖^2) ≤ ‖u a‖^2 := by
    obtain ⟨z,db⟩ := a
    cases e : db x with
    | none => simp [selectOutcome,e]
    | some y => simp [selectOutcome,e,apply_ite]
  calc
    _ = ∑ a, ∑ y, ‖selectOutcome x y u a‖^2 := by
      simp only [readBranch,LinearIsometryEquiv.norm_map,PiLp.norm_sq_eq_of_L2]
      exact Finset.sum_comm
    _ ≤ ∑ a, ‖u a‖^2 := Finset.sum_le_sum fun a _ => each a
    _ = ‖v‖^2 := by rw [←PiLp.norm_sq_eq_of_L2,LinearIsometryEquiv.norm_map]

private theorem independent_total (x : X) (v : State (Z × DB X Y)) : ∑ y, ‖independent x y v‖^2 = ‖v‖^2 := by
  have h : (Fintype.card Y : ℝ) ≠ 0 := by exact_mod_cast Fintype.card_ne_zero
  simp [independent,norm_smul,mul_pow,amplitude,Complex.norm_real,Real.norm_eq_abs,sq_abs,inv_pow,
    Real.sq_sqrt,←mul_assoc,h]

/-- Squared Hilbert distance of the full classical outcome instrument. -/
theorem conditioning_error (x : X) (v : State (Z × DB X Y)) :
    ∑ y, ‖readBranch x y v - independent x y v‖^2 ≤ 4 * ‖occupied x v‖^2 := by
  let u := occupied x v
  have eq (y : Y) : readBranch x y v-independent x y v = readBranch x y u-independent x y u := by
    apply (congrArg (fun w => readBranch x y w-independent x y w) (decompose_cell x v)).trans
    simp only [read_add,read_vacant,independent,map_add,smul_add]; dsimp only [u]; abel
  have each (y : Y) : ‖readBranch x y u-independent x y u‖^2 ≤
      2*(‖readBranch x y u‖^2+‖independent x y u‖^2) := by
    have h := norm_sub_le (readBranch x y u) (independent x y u)
    have hs := pow_le_pow_left₀ (norm_nonneg _) h 2
    nlinarith [sq_nonneg (‖readBranch x y u‖-‖independent x y u‖)]
  simp only [eq]
  apply (Finset.sum_le_sum (fun y _ => each y)).trans
  rw [←Finset.mul_sum,Finset.sum_add_distrib,independent_total]
  linarith [read_total x u]

end
end Frodo.Security.QuantumChallengeCell

import SecurityProofs.Quantum.ChallengeCell

/-! Honest first read from an empty compressed table. Decompress at the
challenge address, measure its value, and return the cell to the compressed
basis. The joint state and exact probability of every outcome are computed. -/
namespace Frodo.Security.QuantumChallengeCell
open QuantumPuncture QuantumExtract Function
open scoped Classical
noncomputable section
variable {X Y Z : Type} [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z]
set_option maxRecDepth 5000
set_option maxHeartbeats 700000
set_option linter.unusedSectionVars false

def offEmpty (x : X) (db : DB X Y) : Prop := ∀ i, i ≠ x → db i = none

def atCell (x : X) (u : Cell Y) (ψ : State Z) : State (Z × DB X Y) :=
  (WithLp.equiv 2 _).symm fun ⟨z,db⟩ => if offEmpty x db then u (db x) * ψ z else 0

def emptyInit (ψ : State Z) : State (Z × DB X Y) :=
  (WithLp.equiv 2 _).symm fun ⟨z,db⟩ => if db = fun _ => none then ψ z else 0

def conditioned (x : X) (y : Y) (ψ : State Z) : State (Z × DB X Y) :=
  atCell x (decompress Y (stored y)) ψ

theorem empty_at (x : X) (ψ : State Z) : emptyInit (X:=X) (Y:=Y) ψ = atCell x (empty Y) ψ := by
  ext ⟨z,db⟩
  have eq : db = (fun _ => none) ↔ offEmpty x db ∧ db x = none := by
    constructor
    · rintro rfl; exact ⟨fun _ _ => rfl,rfl⟩
    · rintro ⟨h,e⟩; funext i; by_cases hi : i=x
      · exact hi ▸ e
      · exact h i hi
  by_cases off : offEmpty x db <;> by_cases atx : db x=none <;>
    simp [emptyInit,atCell,eq,off,atx,empty,PiLp.single_apply]

theorem framed_at (x : X) (y : Y) (ψ : State Z) :
    frame x y (emptyInit ψ) = atCell x (stored y) ψ := by
  rw [empty_at x]
  ext ⟨z,db⟩
  have off : offEmpty x (swapDB x y db) ↔ offEmpty x db := by
    unfold offEmpty swapDB; constructor <;> intro h i ne <;> simpa [update_of_ne ne] using h i ne
  have here : swapDB x y db x = Equiv.swap none (some y) (db x) := update_self ..
  rw [frame_at]
  simp only [atCell,WithLp.equiv_symm_apply,PiLp.toLp_apply,off,here]
  by_cases eq : db x=some y
  · simp [here,eq,stored,empty,PiLp.single_apply]
  · have ne : Equiv.swap none (some y) (db x) ≠ none := by
      intro h
      have := congrArg (Equiv.swap none (some y)) h
      exact eq (by simpa using this)
    simp [here,eq,ne,stored,empty,PiLp.single_apply]

private theorem slice (x : X) (u : Cell Y) (ψ : State Z) (z : Z) :
    (∑ db, ‖atCell x u ψ (z,db)‖^2) = ‖u‖^2*‖ψ z‖^2 := by
  rw [←(dbSplit (Y:=Y) x).sum_comp (fun db => ‖atCell x u ψ (z,db)‖^2),Fintype.sum_prod_type]
  have empty_iff (s : {i:X // i≠x} → Option Y) (o : Option Y) :
      offEmpty x (dbSplit x (s,o)) ↔ s = fun _ => none := by
    constructor
    · intro h; funext i; simpa [dbSplit,i.property] using h i.1 i.2
    · rintro rfl; intro i ne; simp [dbSplit,ne]
  rw [Finset.sum_eq_single (fun _ => none)]
  · have empty_eval (o : Option Y) : atCell x u ψ (z,dbSplit x (fun _ => none,o)) = u o * ψ z := by
      change (if _ then _ else _) = _
      rw [if_pos ((empty_iff _ _).mpr rfl)]
      exact congrArg (fun o => u o * ψ z) (dif_pos rfl)
    simp only [empty_eval,norm_mul,mul_pow,←Finset.sum_mul,←PiLp.norm_sq_eq_of_L2 (fun _ : Option Y => ℂ)]
  · intro a _ ne
    apply Finset.sum_eq_zero; intro o _
    have no := fun h => ne ((empty_iff a o).mp h)
    change ‖if offEmpty x (dbSplit x (a,o)) then _ else (0:ℂ)‖^2 = 0
    rw [if_neg no]; simp
  · simp

theorem atCell_norm_sq (x : X) (u : Cell Y) (ψ : State Z) :
    ‖atCell x u ψ‖^2 = ‖u‖^2*‖ψ‖^2 := by
  rw [PiLp.norm_sq_eq_of_L2,Fintype.sum_prod_type]
  simp_rw [slice]
  rw [←Finset.mul_sum,PiLp.norm_sq_eq_of_L2 (fun _ : Z => ℂ)]

theorem emptyInit_unit (ψ : State Z) (unit : ‖ψ‖=1) :
    ‖emptyInit (X:=X) (Y:=Y) ψ‖=1 := by
  have sq : ‖emptyInit (X:=X) (Y:=Y) ψ‖^2=1 := by
    rw [PiLp.norm_sq_eq_of_L2,Fintype.sum_prod_type]
    have row (z : Z) : (∑ db : DB X Y, ‖emptyInit ψ (z,db)‖^2) = ‖ψ z‖^2 := by
      rw [Finset.sum_eq_single (fun _ => none)]
      · simp [emptyInit]
      · intro a _ ne; simp [emptyInit,ne]
      · simp
    simp only [row,←PiLp.norm_sq_eq_of_L2 (fun _ : Z => ℂ),unit,one_pow]
  nlinarith [norm_nonneg (emptyInit (X:=X) (Y:=Y) ψ)]

theorem conditioned_unit (x : X) (y : Y) (ψ : State Z) (unit : ‖ψ‖=1) :
    ‖conditioned x y ψ‖=1 := by
  have sq : ‖conditioned x y ψ‖^2=1 := by
    rw [conditioned,atCell_norm_sq,LinearIsometryEquiv.norm_map,unit]
    simp [stored]
  nlinarith [norm_nonneg (conditioned x y ψ)]

theorem conditioned_close (x : X) (y : Y) (ψ : State Z) (unit : ‖ψ‖=1) :
    ‖conditioned x y ψ - frame x y (emptyInit ψ)‖ ≤ Real.sqrt (2/(Fintype.card Y:ℝ)) := by
  rw [framed_at,conditioned]
  have eq (u v : Cell Y) : atCell x u ψ - atCell x v ψ = atCell x (u-v) ψ := by
    ext ⟨z,db⟩
    by_cases h : offEmpty x db <;> simp [atCell,h,sub_mul]
  rw [eq]
  apply Real.le_sqrt_of_sq_le
  rw [atCell_norm_sq,unit,one_pow,mul_one,conditioned_distance_sq]

end
end Frodo.Security.QuantumChallengeCell

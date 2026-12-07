import SecurityProofs.Quantum.ExtractTransparency
import SecurityProofs.Quantum.DecapUniform

/-! Conditioning one classical oracle value and then switching to the
compressed representation. The database transposition exchanges the empty
and genuine recorded values, preserving extraction at every other target. -/
namespace Frodo.Security.QuantumChallengeCell
open QuantumPuncture QuantumExtract Function
open scoped Classical
noncomputable section
set_option maxRecDepth 5000
set_option maxHeartbeats 700000
set_option linter.unusedSectionVars false
variable {X Y Z A B : Type} [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z]
  [Fintype A] [Fintype B]

abbrev DB (X Y : Type) := X → Option Y
def groups : A × B ≃ Σ _ : A, B := ⟨fun a => ⟨a.1,a.2⟩,fun t => (t.1,t.2),fun _=>rfl,fun _=>rfl⟩

def rows : State (A × B) ≃ₗᵢ[ℂ] PiLp 2 (fun _ : A => State B) :=
  (LinearIsometryEquiv.piLpCongrLeft 2 ℂ ℂ groups).trans
    (LinearIsometryEquiv.piLpCurry ℂ 2 (fun (_ : A) (_ : B) => ℂ))

def act (U : A → Unitary B) : Unitary (A × B) :=
  (rows.trans (LinearIsometryEquiv.piLpCongrRight 2 U)).trans rows.symm

@[simp] theorem act_apply (U : A → Unitary B) (v : State (A × B)) (a : A) (b : B) :
    act U v (a,b) = U a ((WithLp.equiv 2 _).symm fun j => v (a,j)) b := rfl

def dbSplit (x : X) : (({i : X // i ≠ x} → Option Y) × Option Y) ≃ DB X Y where
  toFun := fun ⟨r,o⟩ i => if h : i=x then o else r ⟨i,h⟩
  invFun d := (fun i => d i.val,d x)
  left_inv := by rintro ⟨r,o⟩; simp; funext i; simp [i.property]
  right_inv := by intro db; funext i; by_cases e : i=x <;> simp_all

private def split (x : X) := LinearIsometryEquiv.piLpCongrLeft 2 ℂ ℂ (dbSplit (Y:=Y) x).symm

def cellGate (x : X) (U : Unitary (Option Y)) : Unitary (DB X Y) :=
  ((split x).trans (act (fun _ => U))).trans (split x).symm

theorem cellGate_at (x : X) (U : Unitary (Option Y)) (v : State (DB X Y)) (db : DB X Y) :
    cellGate x U v db = ∑ o, matrixEntry U (db x) o * v (update db x o) := by
  simp only [cellGate,split,LinearIsometryEquiv.trans_apply,LinearIsometryEquiv.piLpCongrLeft_symm,Equiv.symm_symm]
  change U ((WithLp.equiv 2 _).symm fun o => v (dbSplit x (fun i => db i.val,o))) (db x) = _
  rw [matrix_action]
  apply Finset.sum_congr rfl
  intro o _
  apply congrArg (_ * ·)
  change v _ = v _
  apply congrArg (fun b => v b)
  funext i
  by_cases e : i=x <;> simp [dbSplit,e,update]

def swapDB (x : X) (y : Y) (db : DB X Y) := update db x (Equiv.swap none (some y) (db x))

@[simp] theorem swap_twice (x : X) (y : Y) (db : DB X Y) : swapDB x y (swapDB x y db) = db := by
  simp [swapDB,update_idem]

def permutation (x : X) (y : Y) : Equiv.Perm (DB X Y) :=
  ⟨swapDB x y,swapDB x y,swap_twice x y,swap_twice x y⟩

def frame (x : X) (y : Y) : Unitary (Z × DB X Y) :=
  LinearIsometryEquiv.piLpCongrLeft 2 ℂ ℂ ((Equiv.refl Z).prodCongr (permutation x y))

@[simp] theorem frame_at (x : X) (y : Y) (v : State (Z × DB X Y)) (z : Z) (db : DB X Y) :
    frame x y v (z,db) = v (z,swapDB x y db) := rfl

theorem frame_twice (x : X) (y : Y) (v : State (Z × DB X Y)) : frame x y (frame x y v) = v := by
  ext ⟨z,db⟩; rw [frame_at,frame_at,swap_twice]

theorem swap_update (a x : X) (y : Y) (ne : x ≠ a) (db : DB X Y) (o : Option Y) :
    swapDB a y (update db x o) = update (swapDB a y db) x o := by
  simp [swapDB,update_of_ne ne.symm,update_comm ne]

theorem cell_swap (a x : X) (y : Y) (ne : x ≠ a) (U : Unitary (Option Y))
    (v : State (DB X Y)) (db : DB X Y) :
    cellGate x U ((WithLp.equiv 2 _).symm fun d => v (swapDB a y d)) db =
      cellGate x U v (swapDB a y db) := by
  rw [cellGate_at,cellGate_at]
  simp only [WithLp.equiv_symm_apply,PiLp.toLp_apply,swap_update a x y ne]
  have ha : swapDB a y db x = db x := update_of_ne ne _ _
  rw [ha]

theorem extraction_swap [LinearOrder X] (S : X → Finset Y) (a : X) (y : Y) (safe : y ∉ S a) (db : DB X Y) :
    extraction S (swapDB a y db) = extraction S db := by
  apply congrArg first
  ext i
  by_cases e : i=a
  · subst i
    have unchanged (o : Option Y) :
        inFiber (S a) (Equiv.swap none (some y) o) = inFiber (S a) o := by
      cases o with
      | none => simp [inFiber,safe]
      | some v =>
        by_cases eq : v=y
        · subst v; simp [inFiber,safe]
        · rw [Equiv.swap_apply_of_ne_of_ne (by simp) (by simpa using eq)]
    have here : swapDB a y db a = Equiv.swap none (some y) (db a) :=
      @Function.update_self _ _ (Classical.typeDecidableEq X) _ _ _
    simp only [Finset.mem_filter,Finset.mem_univ,true_and,here,unchanged]
  · have unchanged : swapDB a y db i = db i := @update_of_ne _ _ (Classical.typeDecidableEq X) _ _ e _ _
    simp only [Finset.mem_filter,unchanged]

def stored (y : Y) : Cell Y := EuclideanSpace.single (some y) 1

/-- The true compressed cell after measuring its ordinary value differs from
the basis entry used by the transposition in squared norm exactly 2/|Y|. -/
theorem conditioned_distance_sq (y : Y) :
    ‖decompress Y (stored y) - stored y‖^2 = 2/(Fintype.card Y:ℝ) := by
  rw [decompress_apply]
  have h : ∀ u v : Cell Y, u-v-u = -v := by intro u v; abel
  rw [h,norm_neg,norm_smul,mul_pow,axis_sq]
  have ip : ‖inner (𝕜:=ℂ) (axis Y) (stored y)‖^2 = (Fintype.card Y:ℝ)⁻¹ := by
    rw [stored,EuclideanSpace.inner_single_right]
    simp [axis,empty,QuantumExtract.flat,Real.sq_sqrt,Complex.norm_real,Real.norm_eq_abs,inv_pow]
  rw [ip]; ring

end
end Frodo.Security.QuantumChallengeCell

import SecurityProofs.Quantum.RewindControl

/-! Work gates controlled by an immutable history register. A gate can use
the salt, key and ciphertext of every reply already recorded on its branch. -/
namespace Frodo.Security.QuantumPuncture.Rewind.Online.Control
open QuantumChallengeCell
open Rewind.Frame (Address)
open Serial (Basis)
open Public (Encrypt)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 300000
set_option maxRecDepth 5000
set_option synthInstance.maxSize 2000
set_option pp.maxSteps 350

variable {H E J PK M S R C K : Type} [Fintype H] [Fintype E] [Fintype J]
  [Fintype PK] [Fintype M] [Fintype S] [Fintype R] [Nonempty R]
  [Fintype C] [Fintype K]
attribute [local instance 2000] Classical.typeDecidableEq

private def regroup (H E D : Type) : (H × E) × D ≃ (H × D) × E where
  toFun x := ((x.1.1,x.2),x.1.2)
  invFun x := ((x.1.1,x.2),x.1.2)
  left_inv _ := rfl
  right_inv _ := rfl

private def work (U : H → Unitary E) : Unitary (Basis (H × E) PK M S R) :=
  let g := LinearIsometryEquiv.piLpCongrLeft 2 ℂ ℂ (regroup H E (DB (Address PK M S) R))
  (g.trans (act (fun a => U a.1))).trans g.symm

private def row (v : State (Basis (H × E) PK M S R)) (i : H) (d : DB (Address PK M S) R) :
    State E := (WithLp.equiv 2 _).symm fun e => v ((i,e),d)

private theorem work_at (U : H → Unitary E) (v : State (Basis (H × E) PK M S R))
    (i : H) (e : E) (d : DB (Address PK M S) R) :
    work U v ((i,e),d) = U i (row v i d) e := rfl

/-- Apply a workspace unitary for each history. Loading a reply is the
special case of a permutation on a response register. -/
def compute (enc : Encrypt PK M R C) (pk : J → PK) (h : H → Log J)
    (U : H → Tape J S K C → Unitary E)
    (locality : ∀ i u u', (∀ j ∈ slots (h i), u j = u' j) → U i u = U i u') :
    Control (S := S) (H × E) K enc pk (fun x => h x.1) where
  apply u := work (fun i => U i u)
  local_data := by
    intro u u' l v onLog eq
    ext ⟨⟨i,e⟩,d⟩
    rw [work_at, work_at]
    by_cases hi : h i = l
    · rw [locality i u u' (by rwa [hi])]
    · have zero : row v i d = 0 := by
        ext b
        exact onLog (i,b) d hi
      rw [zero,map_zero,map_zero]
  stable := by
    intro u p j same v
    ext ⟨⟨i,e⟩,d⟩
    have constant (b : E) : p (i,b) = p (i,e) := same (i,b) (i,e) rfl
    rw [work_at,project,project,part_apply,work_at]
    by_cases hj : p (i,e) = j
    · rw [ite_eq_left hj]
      have eq : row (part (fun a => p a.1) j v) i d = row v i d := by
        ext b
        simp only [row,WithLp.equiv_symm_apply, PiLp.toLp_apply,part_apply,ite_eq_left ((constant b).trans hj)]
      rw [eq]
    · rw [ite_eq_right hj]
      have zero : row (part (fun a => p a.1) j v) i d = 0 := by
        ext b
        simp [row, constant b, hj]
      rw [zero,map_zero]
      rfl
  sparse := by
    intro u D q v sv d z big
    obtain ⟨i,e⟩ := z
    have zero : row v i d = 0 := by
      ext b
      exact sv d (i,b) big
    rw [work_at,zero,map_zero]
    rfl
  frame := by
    intro u x r _ v
    ext ⟨⟨i,e⟩,d⟩
    rfl

theorem compute_apply (enc : Encrypt PK M R C) (pk : J → PK) (h : H → Log J)
    (U : H → Tape J S K C → Unitary E)
    (locality : ∀ i u u', (∀ j ∈ slots (h i), u j = u' j) → U i u = U i u')
    (u : Tape J S K C) (v : State (Basis (H × E) PK M S R))
    (i : H) (e : E) (d : DB (Address PK M S) R) :
    (compute enc pk h U locality).apply u v ((i,e),d) =
      U i u ((WithLp.equiv 2 _).symm fun b => v ((i,b),d)) e := rfl

end
end Frodo.Security.QuantumPuncture.Rewind.Online.Control

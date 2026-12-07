import SecurityProofs.Quantum.Figure5.ExtractInstrument

/-! The exact challenge-conditioned initialization of an ordinary G₂ table
with a fresh simulator workspace. -/
namespace Frodo.Security.Figure5ExtractReply
open Frodo Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumExtract
open Figure5ExtractQuery (Database)
open QuantumChallengeCell (offEmpty atCell conditioned stored)
open QuantumDecapInstrument
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
local instance (priority := 2000) deriveEqPinned (p : Profile) : DecidableEq (Derive p) := Classical.typeDecidableEq _
set_option maxHeartbeats 800000
set_option maxRecDepth 6000
set_option linter.unusedSectionVars false
variable {p : Profile} {Z : Type} [Fintype Z]

def cleanInput (pk : Pub p) (ψ : State Z) : State (Reg p Z) :=
  (WithLp.equiv 2 _).symm fun b => if b=clean pk b.2.2.1.1 none (clear p) then ψ b.2.2.1.1 else 0

theorem cleanInput_norm (pk : Pub p) (ψ : State Z) : ‖cleanInput pk ψ‖=‖ψ‖ := by
  apply (sq_eq_sq₀ (norm_nonneg _) (norm_nonneg _)).mp
  simp only [PiLp.norm_sq_eq_of_L2]
  have one (b : Reg p Z) : ‖cleanInput pk ψ b‖^2 =
      ∑ z, if b=clean pk z none (clear p) then ‖ψ z‖^2 else 0 := by
    rw [Finset.sum_eq_single b.2.2.1.1]
    · change ‖if b=clean pk b.2.2.1.1 none (clear p) then ψ b.2.2.1.1 else (0:ℂ)‖^2 = _
      split <;> simp only [norm_zero,ne_eq,OfNat.ofNat_ne_zero,not_false_eq_true,zero_pow]
    · intro z _ ne
      exact if_neg (fun e => ne (congrArg (fun x : Reg p Z => x.2.2.1.1) e).symm)
    · simp
  simp_rw [one]
  rw [Finset.sum_comm]
  apply Finset.sum_congr rfl
  intro z _
  rw [Finset.sum_eq_single (clean pk z none (clear p))]
  · exact if_pos rfl
  · intro j _ ne
    exact if_neg ne
  · simp

open private QuantumExtract.switch_tensor from SecurityProofs.Quantum.ExtractTransparency

private theorem change_tensor {X Y : Type} [Fintype X] [Fintype Y] [Nonempty Y] [DecidableEq X]
    (xs : List X) (nd : xs.Nodup) (c : X → Cell Y) (ψ : Z → ℂ) :
    basisChange xs (tensor c ψ) =
      tensor (fun x => if x ∈ xs then QuantumExtract.decompress Y (c x) else c x) ψ := by
  induction xs with
  | nil => simp [basisChange]
  | cons i is ih =>
    rw [basisChange,ih (List.nodup_cons.mp nd).2,QuantumExtract.switch_tensor]
    apply congrArg (fun v => tensor v ψ)
    funext x
    by_cases h : x=i
    · subst x; simp [List.nodup_cons.mp nd]
    · simp [Function.update_of_ne h,h]

/-- The named derivation address contains the given honest pair. Every
other ordinary table cell is an independent uniform answer. -/
def pinned (a : Derive p) (y : Pair p) (ψ : State Z) : Input p Z :=
  (WithLp.equiv 2 _).symm fun ⟨z,db⟩ =>
    tensor (fun i => if i=a then stored y else QuantumExtract.flat (Pair p)) ψ db z

variable [LinearOrder (Derive p)]

theorem compress_pinned (a : Derive p) (y : Pair p) (ψ : State Z) (db : Database p) (z : Z) :
    Sequence.compress (pinned a y ψ) db z = conditioned a y ψ (z,db) := by
  let cells := fun i : Derive p => if i=a then stored y else QuantumExtract.flat (Pair p)
  unfold Sequence.compress
  rw [show (fun x y : Derive p => LinearOrder.toDecidableEq x y) = deriveEqPinned p from Subsingleton.elim ..]
  change basisChange Finset.univ.toList (tensor cells ψ) db z = _
  rw [change_tensor _ (Finset.nodup_toList _)]
  simp only [Finset.mem_toList,Finset.mem_univ,if_true]
  change (∏ i, (QuantumExtract.decompress (Pair p) (cells i)) (db i))*ψ z =
    if offEmpty a db then _ else _
  by_cases off : offEmpty a db
  · rw [if_pos off,←Finset.mul_prod_erase Finset.univ _ (Finset.mem_univ a)]
    have ones : (∏ i ∈ Finset.univ.erase a, (QuantumExtract.decompress (Pair p) (cells i)) (db i))=1 := by
      apply Finset.prod_eq_one
      intro i hi
      have e := Finset.ne_of_mem_erase hi
      simp [cells,e,QuantumExtract.decompress_flat,off i e,QuantumExtract.empty]
    simp [cells,ones]
  · rw [if_neg off]
    obtain ⟨i,h⟩ := Classical.not_forall.mp off
    have hi := Classical.not_imp.mp h
    have zero : (QuantumExtract.decompress (Pair p) (cells i)) (db i)=0 := by
      simp [cells,hi.1,QuantumExtract.decompress_flat,QuantumExtract.empty,PiLp.single_apply,hi.2,Ne.symm hi.2]
    rw [Finset.prod_eq_zero (Finset.mem_univ i) zero,zero_mul]

theorem conditioned_cleanInput (pk : Pub p) (a : Derive p) (y : Pair p) (ψ : State Z) :
    conditioned a y (cleanInput pk ψ) = load pk (pinned a y ψ) := by
  ext ⟨⟨x,r,⟨z,en,t,k⟩,b⟩,db⟩
  simp only [load,WithLp.equiv_symm_apply,PiLp.toLp_apply,compress_pinned,conditioned,atCell,cleanInput,clean,
    Prod.mk.injEq,and_true,true_and]
  by_cases clean : x=Sum.inl pk ∧ r=clear p ∧ en=false ∧ t=none ∧ k=clear p ∧ b=false
  · obtain ⟨rfl,rfl,rfl,rfl,rfl,rfl⟩ := clean
    simp
  · rw [if_neg clean]
    by_cases h : offEmpty a db <;> simp_all

end
end Frodo.Security.Figure5ExtractReply

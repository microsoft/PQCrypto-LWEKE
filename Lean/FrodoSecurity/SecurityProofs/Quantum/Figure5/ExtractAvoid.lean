import SecurityProofs.Quantum.Figure5.ExtractReplyExact

/-! Locality of the flagged read away from two exact programmed addresses.
An untouched compressed challenge cell stays empty. -/
namespace Frodo.Security.Figure5ExtractAvoid
open Frodo Figure5Profile Figure5QuantumCPA Figure5ExtractGates QROM QuantumPuncture
open Figure5ExtractQuery (Database Visible Basis)
open Figure5ExtractReply (Reg Work mode)
open QuantumChallengeCell (frame swapDB)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
local instance (priority := 2000) deriveEq (p : Profile) : DecidableEq (Derive p) := Classical.typeDecidableEq _
set_option maxHeartbeats 500000
set_option maxRecDepth 6000
set_option linter.unusedSectionVars false
variable {p : Profile} {W Z : Type} [Fintype W] [Fintype Z]

def Supported (P : Visible p W → Prop) (v : State (Basis p W)) : Prop :=
  ∀ b, ¬ P b → ∀ db, v (b,db)=0

def Vacant (a : Derive p) (v : State (Basis p W)) : Prop :=
  ∀ b db, db a ≠ none → v (b,db)=0

def allowed (a : Derive p) (j : Final p) (b : Visible p W) : Prop :=
  b.1 ≠ .inr (.inl a) ∧ b.1 ≠ .inr (.inr j)

theorem decomp_support (P : Visible p W → Prop) (v : State (Basis p W)) (h : Supported P v) :
    Supported P (Figure5ExtractQuery.decompress v) := by
  intro b off db
  change Figure5ExtractQuery.switchAt b.1 ((WithLp.equiv 2 _).symm (fun d => v (b,d))) db=0
  have zero : (WithLp.equiv 2 _).symm (fun d => v (b,d))=(0 : State (Database p)) := by ext d; exact h b off d
  rw [zero,map_zero]; rfl

private theorem decomp_vac (a : Derive p) (v : State (Basis p W)) (vac : Vacant a v)
    (off : Supported (fun b => b.1 ≠ .inr (.inl a)) v) : Vacant a (Figure5ExtractQuery.decompress v) := by
  rintro ⟨addr,r,w⟩ db occupied
  rcases addr with pk | (x|j)
  · exact vac _ _ occupied
  · by_cases eq : x=a
    · subst x; exact decomp_support _ _ off _ (fun h => h rfl) db
    · change QuantumChallengeCell.cellGate x _ _ db=0
      rw [QuantumChallengeCell.cellGate_at]
      apply Finset.sum_eq_zero
      intro o _
      have ne : Function.update db x o a ≠ none := by rwa [Function.update_of_ne (Ne.symm eq)]
      exact mul_eq_zero_of_right _ (vac _ _ ne)
  · exact vac _ _ occupied

private theorem decomp_frame (a : Derive p) (y : Pair p) (v : State (Basis p W))
    (off : Supported (fun b => b.1 ≠ .inr (.inl a)) v) :
    Figure5ExtractQuery.decompress (frame a y v)=frame a y (Figure5ExtractQuery.decompress v) := by
  ext ⟨⟨b,r,w⟩,db⟩
  rcases b with pk | (x|j)
  · rfl
  · by_cases eq : x=a
    · subst x
      have foff : Supported (fun b : Visible p W => b.1 ≠ .inr (.inl a)) (frame a y v) := fun b h db => off b h (swapDB a y db)
      rw [QuantumChallengeCell.frame_at,decomp_support _ _ foff _ (fun h => h rfl),decomp_support _ _ off _ (fun h => h rfl)]
    · exact QuantumChallengeCell.cell_swap a x y eq (QuantumExtract.decompress _)
        ((WithLp.equiv 2 _).symm fun d => v ((.inr (.inl x),r,w),d)) db
  · rfl

private def ordinary (g : G₁ p) (f : F p) : Unitary (Basis p (Work p Z × Bool)) :=
  (Figure5ExtractQuery.read g f).trans (Figure5ExtractFlag.toggle mode)

theorem ordinary_at (g : G₁ p) (f : F p) (v : Figure5ExtractReply.Ket p Z) (db : Database p) (i : Reg p Z) :
    ordinary g f v (i,db)=v ((Figure5ExtractReply.ask g f db).symm i,db) := by rcases i with ⟨a,k,w,b⟩; rfl

theorem query_support (P : Reg p Z → Prop) (g : G₁ p) (f : F p) (v : Figure5ExtractReply.Ket p Z)
    (stable : ∀ i db, P ((Figure5ExtractReply.ask g f db).symm i) → P i) (on : Supported P v) :
    Supported P (Figure5ExtractFlag.query mode g f v) := by
  apply decomp_support
  change Supported P (ordinary g f (Figure5ExtractQuery.decompress v))
  intro i no db
  rw [ordinary_at]
  exact decomp_support _ _ on _ (fun h => no (stable i db h)) _

theorem query_vac (a : Derive p) (g : G₁ p) (f : F p) (v : Figure5ExtractReply.Ket p Z)
    (vac : Vacant a v) (off : Supported (fun b => b.1 ≠ .inr (.inl a)) v) :
    Vacant a (Figure5ExtractFlag.query mode g f v) := by
  have d₁ := decomp_vac a v vac off
  have d₂ := decomp_support _ _ off
  apply decomp_vac
  · change Vacant a (ordinary g f (Figure5ExtractQuery.decompress v))
    intro i db ne; rw [ordinary_at]; exact d₁ _ _ ne
  · change Supported _ (ordinary g f (Figure5ExtractQuery.decompress v))
    intro i no db; rw [ordinary_at]; exact d₂ ((Figure5ExtractReply.ask g f db).symm i) no _

private theorem ordinary_frame (a : Derive p) (j : Final p) (y : Pair p) (g : G₁ p) (f : F p)
    (z : Field p) (v : Figure5ExtractReply.Ket p Z) (ok : Supported (allowed a j) v) :
    ordinary g (Function.update f j z) (frame a y v) = frame a y (ordinary g f v) := by
  ext ⟨⟨u,k,w,b⟩,db⟩
  rw [ordinary_at,QuantumChallengeCell.frame_at,QuantumChallengeCell.frame_at,ordinary_at]
  by_cases h : allowed a j (u,k,w,b)
  · rcases h with ⟨h₁,h₂⟩
    rcases u with pk | (x|i)
    · rfl
    · have ne : x≠a := fun e => h₁ (by rw [e])
      have eq : swapDB a y db x=db x := Function.update_of_ne ne _ _
      change v ((_,wordXor k ((db x).elim _ _),w,Bool.xor b (mode w && (db x).isNone)),_) =
        v ((_,wordXor k ((swapDB a y db x).elim _ _),w,Bool.xor b (mode w && (swapDB a y db x).isNone)),_)
      rw [eq]
    · have ne : i≠j := fun e => h₂ (by rw [e])
      change v ((_,wordXor k (pad _ (Figure5Wire.field (Function.update f j z i))),_,_),_) =
        v ((_,wordXor k (pad _ (Figure5Wire.field (f i))),_,_),_)
      rw [Function.update_of_ne ne]
      rfl
  · rw [ok ((Figure5ExtractReply.ask g (Function.update f j z) db).symm (u,k,w,b)) h,
      ok ((Figure5ExtractReply.ask g f (swapDB a y db)).symm (u,k,w,b)) h]

theorem query_frame (a : Derive p) (j : Final p) (y : Pair p) (g : G₁ p) (f : F p)
    (z : Field p) (v : Figure5ExtractReply.Ket p Z) (ok : Supported (allowed a j) v) :
    Figure5ExtractFlag.query mode g (Function.update f j z) (frame a y v) =
      frame a y (Figure5ExtractFlag.query mode g f v) := by
  have off : Supported (fun b => b.1 ≠ .inr (.inl a)) v := fun i no => ok i (fun h => no h.1)
  have d₁ := decomp_support (allowed a j) v ok
  have d₂ : Supported (fun b => b.1 ≠ .inr (.inl a)) (ordinary g f (Figure5ExtractQuery.decompress v)) := by
    intro i no db
    rw [ordinary_at]
    exact d₁ ((Figure5ExtractReply.ask g f db).symm i) (fun h => no h.1) db
  change Figure5ExtractQuery.decompress (ordinary g (Function.update f j z)
    (Figure5ExtractQuery.decompress (frame a y v))) =
      frame a y (Figure5ExtractQuery.decompress (ordinary g f (Figure5ExtractQuery.decompress v)))
  exact (congrArg (fun w : Figure5ExtractReply.Ket p Z =>
      Figure5ExtractQuery.decompress (ordinary g (Function.update f j z) w)) (decomp_frame a y v off)).trans
    ((congrArg (fun w : Figure5ExtractReply.Ket p Z => Figure5ExtractQuery.decompress w)
      (ordinary_frame a j y g f z (Figure5ExtractQuery.decompress v) d₁)).trans
        (decomp_frame a y (ordinary g f (Figure5ExtractQuery.decompress v)) d₂))

end
end Frodo.Security.Figure5ExtractAvoid

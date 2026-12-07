import SecurityProofs.Quantum.ChallengeCell
import SecurityProofs.Quantum.Figure5.ExtractMonitor

/-! A single tagged quantum call to Figure 5. G₁ and F use ordinary tables.
The G₂ branch decompresses the addressed cell, applies its XOR answer,
and recompresses that cell. The frame transposition and reprogrammed F
query agree with the private reference after the challenge monitor misses. -/
namespace Frodo.Security.Figure5ExtractQuery
open Frodo Figure5Profile Figure5QuantumCPA QROM QuantumPuncture
open QuantumChallengeCell (DB cellGate act frame swapDB)
open Figure5QuantumMonitor (marksAddress Secrets)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
local instance (priority := 2000) deriveEq (p : Profile) : DecidableEq (Derive p) := Classical.typeDecidableEq _
set_option linter.unusedSectionVars false
set_option maxRecDepth 6000
set_option maxHeartbeats 900000
variable {p : Profile} {W : Type} [Fintype W]

abbrev Database (p : Profile) := DB (Derive p) (Pair p)
abbrev Visible (p : Profile) (W : Type) := QROM.Basis (Addr p) W (width p)
abbrev Basis (p : Profile) (W : Type) := Visible p W × Database p
def addr (i : Basis p W) : Addr p := i.1.1

def switchAt (a : Addr p) : Unitary (Database p) :=
  match a with
  | .inr (.inl x) => cellGate (X:=Derive p) (Y:=Pair p) x (QuantumExtract.decompress (Pair p))
  | _ => .refl ℂ _

def decompress : Unitary (Basis p W) := act (A:=Visible p W) (B:=Database p) fun b : Visible p W => switchAt b.1

def answer (g : G₁ p) (f : F p) (db : Database p) : Addr p → Word (width p)
  | .inl pk => pad _ (Figure5Wire.field (g pk))
  | .inr (.inl x) => (db x).elim (fun _ => false) (fun v => pad _ (Figure5Wire.field v.1 ++ Figure5Wire.field v.2))
  | .inr (.inr y) => pad _ (Figure5Wire.field (f y))

private def move (g : G₁ p) (f : F p) (b : Basis p W) : Basis p W :=
  ((b.1.1,wordXor b.1.2.1 (answer g f b.2 b.1.1),b.1.2.2),b.2)
private theorem move_twice (g : G₁ p) (f : F p) (b : Basis p W) : move g f (move g f b) = b := by
  rcases b with ⟨⟨x,y,w⟩,db⟩; simp [move]

def read (g : G₁ p) (f : F p) : Unitary (Basis p W) :=
  LinearIsometryEquiv.piLpCongrLeft 2 ℂ ℂ (⟨move g f,move g f,move_twice g f,move_twice g f⟩ : Equiv.Perm _)
def query (g : G₁ p) (f : F p) : Unitary (Basis p W) :=
  (decompress.trans (read g f)).trans decompress

private def Vanish (t : Secrets p) (v : State (Basis p W)) :=
  ∀ (b : Visible p W), marksAddress b.1 t → ∀ db, v (b,db)=0

private theorem switch_vanish (t : Secrets p) (v : State (Basis p W)) (h : Vanish t v) :
    Vanish t (decompress v) := by
  intro b m db
  change switchAt b.1 ((WithLp.equiv 2 _).symm (fun d => v (b,d))) db = 0
  have zero : (WithLp.equiv 2 _).symm (fun d => v (b,d)) = (0 : State (Database p)) := by ext d; exact h b m d
  rw [zero,map_zero]; rfl

private theorem read_vanish (g : G₁ p) (f : F p) (t : Secrets p) (v : State (Basis p W)) (h : Vanish t v) :
    Vanish t (read g f v) := by
  rintro ⟨x,y,w⟩ h₀ db
  exact h (x,wordXor y (answer g f db x),w) h₀ db

private theorem switch_frame (a : Derive p) (y : Pair p) (v : State (Basis p W))
    (h : Vanish (a.2.1,y.2) v) : decompress (frame a y v) = frame a y (decompress v) := by
  ext ⟨⟨x,ans,w⟩,db⟩
  rcases x with pk | (u|f)
  · rfl
  · by_cases e : u=a
    · subst u
      have on : marksAddress (.inr (.inl a)) (a.2.1,y.2) := rfl
      have hv : Vanish (a.2.1,y.2) (frame a y v) := fun b hb d => h b hb (swapDB a y d)
      rw [QuantumChallengeCell.frame_at,switch_vanish _ _ hv _ on, switch_vanish _ _ h _ on]
    · exact QuantumChallengeCell.cell_swap a u y e (QuantumExtract.decompress _) ((WithLp.equiv 2 _).symm
        fun d => v ((Sum.inr (Sum.inl u),ans,w),d)) db
  · rfl

private theorem answer_off (a : Derive p) (y : Pair p) (g : G₁ p) (f f' : F p)
    (same : ∀ u : Final p, u.2.2 ≠ y.2 → f' u = f u) (db : Database p)
    (x : Addr p) (off : ¬ marksAddress x (a.2.1,y.2)) :
    answer g f' db x = answer g f (swapDB a y db) x := by
  rcases x with pk | (u|j)
  · rfl
  · have ne : u ≠ a := fun e => off (by subst u; rfl)
    have dbEq : swapDB a y db u = db u := Function.update_of_ne ne _ _
    simp only [answer,dbEq]
  · simp only [answer,same j off]

private theorem read_frame (a : Derive p) (y : Pair p) (g : G₁ p) (f f' : F p)
    (same : ∀ u : Final p, u.2.2 ≠ y.2 → f' u = f u) (v : State (Basis p W))
    (h : Vanish (a.2.1,y.2) v) : read g f' (frame a y v) = frame a y (read g f v) := by
  ext ⟨⟨x,z,w⟩,db⟩
  change v ((x,wordXor z (answer g f' db x),w),swapDB a y db) =
    v ((x,wordXor z (answer g f (swapDB a y db) x),w),swapDB a y db)
  by_cases e : marksAddress x (a.2.1,y.2)
  · rw [h _ e,h _ e]
  · rw [answer_off a y g f f' same db x e]

theorem query_off (a : Derive p) (y : Pair p) (g : G₁ p) (f f' : F p)
    (same : ∀ u : Final p, u.2.2 ≠ y.2 → f' u = f u) (v : State (Basis p W)) :
    let s := keep (Figure5ExtractMonitor.locus addr (a.2.1,y.2)) v
    query g f' (frame a y s) = frame a y (query g f s) := by
  intro s
  have zero : Vanish (a.2.1,y.2) s := by
    intro b hb db
    have inside : (b,db) ∈ Figure5ExtractMonitor.locus addr (a.2.1,y.2) :=
      Finset.mem_filter.mpr ⟨Finset.mem_univ _,hb⟩
    simp only [s,keep,WithLp.equiv_symm_apply,PiLp.toLp_apply,if_pos inside]
  change decompress (read g f' (decompress (frame a y s))) = _
  rw [switch_frame a y s zero,read_frame a y g f f' same _ (switch_vanish _ _ zero),
    switch_frame a y _ (read_vanish _ _ _ _ (switch_vanish _ _ zero))]
  rfl

end
end Frodo.Security.Figure5ExtractQuery

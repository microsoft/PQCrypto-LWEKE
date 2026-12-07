import SecurityProofs.Quantum.Figure5.ExtractPoint

/-! The private simulator can distinguish a missing ordinary-basis G₂
cell from a genuine all-zero G₂ answer. The flag is toggled on a dedicated
work wire inside the decompress/read/recompress sequence. Disabling it
recovers the serialized public query exactly. -/
namespace Frodo.Security.Figure5ExtractFlag
open Frodo Figure5Profile Figure5QuantumCPA QROM QuantumPuncture
open Figure5ExtractQuery (Basis Visible Database addr)
open QuantumChallengeCell (frame swapDB)
open Figure5QuantumMonitor (marksAddress Secrets)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
local instance (priority := 2000) deriveEq (p : Profile) : DecidableEq (Derive p) := Classical.typeDecidableEq _
set_option linter.unusedSectionVars false
set_option maxRecDepth 5500
set_option maxHeartbeats 700000
variable {p : Profile} {W : Type} [Fintype W]

def missing (enable : W → Bool) (w : W) (db : Database p) : Addr p → Bool
  | .inr (.inl x) => enable w && (db x).isNone
  | _ => false

private def flip (enable : W → Bool) (v : Basis p (W × Bool)) : Basis p (W × Bool) :=
  let ⟨⟨a,k,w,b⟩,db⟩ := v
  ((a,k,w,Bool.xor b (missing enable w db a)),db)

private theorem flip_twice (enable : W → Bool) (v : Basis p (W × Bool)) : flip enable (flip enable v) = v := by
  rcases v with ⟨⟨a,k,w,b⟩,db⟩
  cases b <;> cases h : missing enable w db a <;> simp [flip,h]

def toggle (enable : W → Bool) : Unitary (Basis p (W × Bool)) :=
  LinearIsometryEquiv.piLpCongrLeft 2 ℂ ℂ (⟨flip enable,flip enable,flip_twice enable,flip_twice enable⟩ : Equiv.Perm _)

def query (enable : W → Bool) (g : G₁ p) (f : F p) : Unitary (Basis p (W × Bool)) :=
  ((Figure5ExtractQuery.decompress.trans (Figure5ExtractQuery.read g f)).trans (toggle enable)).trans Figure5ExtractQuery.decompress

theorem disabled (g : G₁ p) (f : F p) (v : State (Basis p (W × Bool))) :
    query (fun _ => false) g f v = Figure5ExtractQuery.query g f v := by
  apply congrArg (Figure5ExtractQuery.decompress (W:=W × Bool))
  let u := Figure5ExtractQuery.read g f (Figure5ExtractQuery.decompress v)
  change toggle (fun _ => false) u = u
  ext ⟨⟨a,k,w,b⟩,db⟩
  rcases a with pk | (x|x) <;> cases b <;> rfl

open private Figure5ExtractQuery.Vanish Figure5ExtractQuery.switch_frame Figure5ExtractQuery.switch_vanish
  Figure5ExtractQuery.read_vanish Figure5ExtractQuery.read_frame from SecurityProofs.Quantum.Figure5.ExtractQuery

private theorem vanishes (enable : W → Bool) (t : Secrets p) (v : State (Basis p (W × Bool)))
    (h : Figure5ExtractQuery.Vanish t v) : Figure5ExtractQuery.Vanish t (toggle enable v) := by
  rintro ⟨a,k,w,b⟩ on db
  exact h (a,k,w,Bool.xor b (missing enable w db a)) on db

private theorem off (enable : W → Bool) (a : Derive p) (y : Pair p) (v : State (Basis p (W × Bool)))
    (h : Figure5ExtractQuery.Vanish (a.2.1,y.2) v) :
    toggle enable (frame a y v) = frame a y (toggle enable v) := by
  ext ⟨⟨u,k,w,b⟩,db⟩
  change v ((u,k,w,Bool.xor b (missing enable w db u)),swapDB a y db) =
    v ((u,k,w,Bool.xor b (missing enable w (swapDB a y db) u)),swapDB a y db)
  rcases u with pk | (x|x)
  · rfl
  · by_cases e : x=a
    · subst x
      have mark : marksAddress (.inr (.inl a)) (a.2.1,y.2) := rfl
      rw [h _ mark,h _ mark]
    · have eq : swapDB a y db x = db x := Function.update_of_ne e _ _
      exact congrArg (fun o : Option (Pair p) => v ((.inr (.inl x),k,w,Bool.xor b (enable w && o.isNone)),swapDB a y db)) eq.symm
  · rfl

def access (enable : W → Bool) : Figure5ExtractPoint.Access p (W × Bool) where
  call := query enable
  off a y g f f' same v := by
    intro s
    have z : Figure5ExtractQuery.Vanish (a.2.1,y.2) s := by
      intro b hb db
      have mem : (b,db) ∈ Figure5ExtractMonitor.locus addr (a.2.1,y.2) :=
        Finset.mem_filter.mpr ⟨Finset.mem_univ _,hb⟩
      simp only [s,keep,WithLp.equiv_symm_apply,PiLp.toLp_apply,if_pos mem]
    have z' := Figure5ExtractQuery.switch_vanish _ _ z
    have z'' := Figure5ExtractQuery.read_vanish g f _ _ z'
    change Figure5ExtractQuery.decompress (toggle enable (Figure5ExtractQuery.read g f'
      (Figure5ExtractQuery.decompress (frame a y s)))) = _
    rw [Figure5ExtractQuery.switch_frame a y s z,Figure5ExtractQuery.read_frame a y g f f' same _ z',
      off enable a y _ z'',Figure5ExtractQuery.switch_frame a y _ (vanishes enable _ _ z'')]
    rfl

end
end Frodo.Security.Figure5ExtractFlag

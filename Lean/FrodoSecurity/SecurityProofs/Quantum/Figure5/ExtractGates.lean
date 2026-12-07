import SecurityProofs.Quantum.Figure5.ExtractQuery

/-! Public preparations for the extractable post-challenge circuit. A
preparation may operate on every visible register and extract adaptively
at a visible ciphertext and salt. Refusal and re-encryption make every
preparation commute with the private challenge-cell frame. -/
namespace Frodo.Security.Figure5ExtractGates
open Frodo Figure5Profile Figure5QuantumCPA QROM QuantumPuncture
open Figure5ExtractQuery (Basis Visible Database)
open QuantumChallengeCell (frame swapDB)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
local instance (priority := 2000) deriveEq (p : Profile) : DecidableEq (Derive p) := Classical.typeDecidableEq _
set_option linter.unusedSectionVars false
set_option maxRecDepth 5500
set_option maxHeartbeats 900000
variable {p : Profile} {W : Type} [Fintype W] [LinearOrder (Derive p)]

abbrev Cipher (p : Profile) := Body p × Salt p

def fiber (pr : Ietf.Primitives) (pk : Pub p) (digest : Field p) (ct : Cipher p) (x : Derive p) :
    Finset (Pair p) := Finset.univ.filter fun y =>
  x.1 = digest ∧ x.2.2 = ct.2 ∧ (pke p pr).encrypt pk x.2.1 y.1 = ct.1

theorem wire_fiber (pr : Ietf.Primitives) (pk : Pub p) (sk : Algebraic.Mat p.d p.n 8)
    (d fb : Field p) (ct : Cipher p) (F₀ : List Bool → Field p) (x : Derive p) :
    let r := QuantumDecapInstrument.wireRequest p pk sk d fb ct F₀
    QuantumDecapInstrument.targetFiber pr r x = fiber pr pk d ct x := by
  intro r
  ext y
  unfold QuantumDecapInstrument.targetFiber QuantumExtract.decapFiber
  cases h : QuantumDecapInstrument.decode r x with
  | none =>
    simp only [Option.elim_none,Finset.notMem_empty, fiber,Finset.mem_filter,Finset.mem_univ,true_and,false_iff]
    rintro ⟨eq,salt,_⟩
    have same : x = r.atMessage x.2.1 := by
      obtain ⟨a,m,s⟩ := x
      change (a,m,s) = (d,m,ct.2); exact Prod.ext eq (Prod.ext rfl salt)
    have h' := QuantumDecapInstrument.decode_at r x.2.1
    rw [←same,h] at h'
    contradiction
  | some m =>
    have eq := QuantumDecapInstrument.at_decode r h
    change (d,m,ct.2)=x at eq
    subst x; simp [fiber]; rfl

/-- The response permutation may append the extraction to a fresh register
or XOR it into an existing register. It preserves the visible target. -/
structure Port (p : Profile) (W : Type) where
  target : Visible p W → Cipher p
  write : Option (Derive p) → Equiv.Perm (Visible p W)
  stable : ∀ o b, target (write o b) = target b


def selected (pr : Ietf.Primitives) (pk : Pub p) (digest : Field p) (challenge ct : Cipher p)
    (db : Database p) : Option (Derive p) :=
  if ct = challenge then none else QuantumExtract.extraction (fiber pr pk digest ct) db

theorem selected_frame (pr : Ietf.Primitives) (pk : Pub p) (a : Derive p) (y : Pair p)
    (ct : Cipher p) (db : Database p) :
    let ch : Cipher p := ((pke p pr).encrypt pk a.2.1 y.1,a.2.2)
    selected pr pk a.1 ch ct (swapDB a y db) = selected pr pk a.1 ch ct db := by
  intro ch
  unfold selected
  split
  · rfl
  next off =>
    apply QuantumChallengeCell.extraction_swap
    simp only [fiber,Finset.mem_filter,Finset.mem_univ,true_and]
    rintro ⟨salt,body⟩
    exact off (Prod.ext body.symm salt.symm)

private def extPerm (pr : Ietf.Primitives) (pk : Pub p) (d : Field p) (ch : Cipher p) (P : Port p W)
    (db : Database p) : Equiv.Perm (Visible p W) where
  toFun b := P.write (selected pr pk d ch (P.target b) db) b
  invFun b := (P.write (selected pr pk d ch (P.target b) db)).symm b
  left_inv b := by simp only [P.stable,Equiv.symm_apply_apply]
  right_inv b := by
    have inv (o : Option (Derive p)) (v : Visible p W) : P.target ((P.write o).symm v) = P.target v :=
      (by simpa only [Equiv.apply_symm_apply] using (P.stable o ((P.write o).symm v)).symm)
    simp only [inv,Equiv.apply_symm_apply]

def byDatabase (U : Database p → Unitary (Visible p W)) : Unitary (Basis p W) :=
  let e := LinearIsometryEquiv.piLpCongrLeft 2 ℂ ℂ (Equiv.prodComm (Visible p W) (Database p))
  (e.trans (QuantumChallengeCell.act U)).trans e.symm

theorem byDatabase_apply (U : Database p → Unitary (Visible p W)) (v : State (Basis p W))
    (z : Visible p W) (db : Database p) :
    byDatabase U v (z,db) = U db ((WithLp.equiv 2 _).symm fun j => v (j,db)) z := by
  simp only [byDatabase,LinearIsometryEquiv.trans_apply,LinearIsometryEquiv.piLpCongrLeft_symm]; rfl

def extractGate (pr : Ietf.Primitives) (pk : Pub p) (d : Field p) (ch : Cipher p) (P : Port p W) :=
  byDatabase fun db => LinearIsometryEquiv.piLpCongrLeft 2 ℂ ℂ (extPerm pr pk d ch P db)

inductive Op (p : Profile) (W : Type) [Fintype W] where
  | visible : Unitary (Visible p W) → Op p W
  | extract : Port p W → Op p W

def gate (pr : Ietf.Primitives) (pk : Pub p) (d : Field p) (ch : Cipher p) : Op p W → Unitary (Basis p W)
  | .visible U => byDatabase fun _ => U
  | .extract P => extractGate pr pk d ch P

def prep (pr : Ietf.Primitives) (pk : Pub p) (d : Field p) (ch : Cipher p) : List (Op p W) → Unitary (Basis p W)
  | [] => .refl ℂ _
  | o::os => (gate pr pk d ch o).trans (prep pr pk d ch os)

theorem gate_frame (pr : Ietf.Primitives) (pk : Pub p) (a : Derive p) (y : Pair p)
    (o : Op p W) (v : State (Basis p W)) :
    let ch : Cipher p := ((pke p pr).encrypt pk a.2.1 y.1,a.2.2)
    gate pr pk a.1 ch o (frame a y v) = frame a y (gate pr pk a.1 ch o v) := by
  intro ch
  ext ⟨b,db⟩
  rw [QuantumChallengeCell.frame_at]
  cases o with
  | visible U => simp only [gate,byDatabase_apply]; rfl
  | extract P =>
    simp only [gate,extractGate,byDatabase_apply]
    change v ((P.write (selected pr pk a.1 ch (P.target b) db)).symm b,swapDB a y db) =
      v ((P.write (selected pr pk a.1 ch (P.target b) (swapDB a y db))).symm b,swapDB a y db)
    rw [selected_frame pr pk a y]

theorem prep_frame (pr : Ietf.Primitives) (pk : Pub p) (a : Derive p) (y : Pair p)
    (os : List (Op p W)) (v : State (Basis p W)) :
    let ch : Cipher p := ((pke p pr).encrypt pk a.2.1 y.1,a.2.2)
    prep pr pk a.1 ch os (frame a y v) = frame a y (prep pr pk a.1 ch os v) := by
  intro ch
  induction os generalizing v with
  | nil => rfl
  | cons o os ih =>
    simp only [prep,LinearIsometryEquiv.trans_apply]
    exact (congrArg _ (gate_frame pr pk a y o v)).trans (ih _)

end
end Frodo.Security.Figure5ExtractGates

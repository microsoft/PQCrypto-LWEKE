import SecurityProofs.Quantum.Figure5.ExtractMacro
import SecurityProofs.Quantum.Figure5.MeasuredPost
import SecurityProofs.Quantum.Figure5.MeasuredFrontierGap

/-! The measured simulator on a single compressed G₂ database. A legal reply
is a branching quantum instrument; each of its branches preserves an empty
challenge cell and intertwines with planting that cell on the survivor state. -/
namespace Frodo.Security.Figure5MeasuredCompiler
open Frodo Figure5Profile Figure5QuantumCPA Figure5MeasuredCCA QuantumDecapInstrument
open QuantumPuncture QuantumChallengeCell Sequence
open Figure5ExtractReply (block load clean clear Reg)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 65000
set_option maxRecDepth 7000
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
variable {X Y Z : Type} [Fintype X] [LinearOrder X] [Fintype Y] [Nonempty Y] [Fintype Z]

abbrev changeDB (v : Sequence.Ket X Y Z) : Sequence.Ket X Y Z := Sparse.asCompressed v

@[simp] theorem change_twice_ket (v : Sequence.Ket X Y Z) : changeDB (changeDB v)=v := by
  ext ⟨z,db⟩
  exact congrFun (congrFun (Sequence.change_twice Finset.univ.toList (amplitude v)) db) z

theorem change_sub_ket (u v : Sequence.Ket X Y Z) : changeDB (u-v)=changeDB u-changeDB v := by
  ext ⟨z,d⟩; exact congrFun (congrFun (compress_sub u v) d) z

def Vac (a : X) (v : Sequence.Ket X Y Z) : Prop := ∀ z db, db a≠none → v (z,db)=0

variable {p : Profile} [LinearOrder (Derive p)]
local instance (priority := 2000) eqDerive (p : Profile) : DecidableEq (Derive p) := Classical.typeDecidableEq _
abbrev CState (p : Profile) (Z : Type) [Fintype Z] := Sequence.Ket (Derive p) (Pair p) Z

/-- Insert a compressed source workspace into the canonical clean hardware state. -/
def enter (pk : Pub p) (v : CState p Z) := load pk (changeDB v)

theorem enter_at (pk : Pub p) (v : CState p Z) (b : Reg p Z) (d : Figure5ExtractQuery.Database p) :
    enter pk v (b,d) = if b=clean pk b.2.2.1.1 none (clear p) then v (b.2.2.1.1,d) else 0 := by
  rcases b with ⟨a,k,⟨z,en,t,r⟩,j⟩
  have twice := congrArg (fun w : CState p Z => w (z,d)) (change_twice_ket v)
  change compress (changeDB v) d z = v (z,d) at twice
  simp [enter,load,clean,twice, and_assoc]

theorem enter_frame (pk : Pub p) (a : Derive p) (y : Pair p) (v : CState p Z) :
    enter pk (frame a y v) = frame (Z:=Reg p Z) a y (enter pk v) := by
  ext ⟨b,d⟩; simp [enter_at,frame_at]

theorem enter_vac (pk : Pub p) (a : Derive p) (v : CState p Z) (h : Vac a v) :
    Figure5ExtractAvoid.Vacant (p:=p) (W:=Figure5ExtractReply.Work p Z × Bool) a (enter pk v) := by
  intro b d occ; simp [enter_at,h _ _ occ]

theorem enter_ready (pk : Pub p) (v : CState p Z) :
    Figure5ExtractAvoid.Supported (p:=p) (W:=Figure5ExtractReply.Work p Z × Bool) (Figure5ExtractMacro.initial pk) (enter pk v) := by
  intro b off d
  apply (enter_at pk v b d).trans (if_neg _)
  intro e
  exact off ⟨congrArg Prod.fst e,congrArg (fun i : Reg p Z => i.2.2.1.2.2.1) e⟩

def decapBranch (pr : Ietf.Primitives) (u : Setup p) (ct : Cipher p) (v : CState p Z)
    (o : Option (Derive p) × Field p) := changeDB (Measured.branch .sim pr (request u ct) (changeDB v) o.1 o.2)

open MeasNoRecord (change_coordinate)
open private Figure5ExtractSchedule.typed_f from SecurityProofs.Quantum.Figure5.ExtractTerminalCPA

/-- Measure the private extraction index and the visible reply, then reuse
the same database and source registers for the next query. -/
theorem decapBranch_at (pr : Ietf.Primitives) (u : Setup p) (ch ct : Cipher p) (legal : ct≠ch)
    (v : CState p Z) (o : Option (Derive p) × Field p) (w : Z) (db : Figure5ExtractQuery.Database p) :
    decapBranch pr u ct v o (w,db) =
    block pr u.pk u.g u.f u.fallback ch (fun _ => ct) (enter u.pk v)
      (clean u.pk w o.1 (keyWord p o.2),db) := by
  let B := block pr u.pk u.g u.f u.fallback ch (fun _ => ct) (enter u.pk v)
  let b := clean u.pk w o.1 (keyWord p o.2)
  let H := fun d z => B (z,d)
  have eq (d : Figure5ExtractQuery.Database p) :
      Measured.branch .sim pr (request u ct) (changeDB v) o.1 o.2 (w,d) =
      QuantumExtract.basisChange Finset.univ.toList H d b := by
    have k := Figure5ExtractReply.step_at pr u.pk u.sk u.g (rawFinal p u.f) u.fallback ch (fun _ : Z => ct)
      (changeDB v) d w legal o.1 o.2
    rw [Figure5ExtractSchedule.typed_f] at k
    have branch := Measured.branch_step (Z:=Z) true pr (request u ct) (changeDB v) o.1 o.2
    exact (congrArg (fun w' : CState p Z => w' (w,d)) branch).trans k.symm
  let dec : DecidableEq (Derive p) := (inferInstance : LinearOrder (Derive p)).toDecidableEq
  change @QuantumExtract.basisChange (Derive p) (Pair p) Z dec _ Finset.univ.toList (Sequence.amplitude _) db w = H db b
  rw [show eqDerive p=dec from Subsingleton.elim ..] at eq
  exact (MeasNoRecord.change_coordinate Finset.univ.toList _ _ w b eq db).trans
    (congrFun (congrFun (Sequence.change_twice Finset.univ.toList H) db) b)

def patch (u : Setup p) (ch : Cipher p) (k z : Field p) : Setup p :=
  {u with f := Function.update u.f (ch.1,ch.2,k) z}

/-- A measured decapsulation is paired outcome by outcome, including its
private extractor result. A continuation may depend on all public replies. -/
theorem decap_survives (pr : Ietf.Primitives) (u : Setup p) (m : Field p) (s : Salt p) (y : Pair p)
    (z : Field p) (ct : Cipher p) (v : CState p Z) (o : Option (Derive p) × Field p)
    (legal : ct ≠ ((pke p pr).encrypt u.pk m y.1,s)) (vac : Vac (u.g u.pk,m,s) v) :
    let a : Derive p := (u.g u.pk,m,s)
    let ch := ((pke p pr).encrypt u.pk m y.1,s)
    Vac a (decapBranch pr u ct v o) ∧
      decapBranch pr (patch u ch y.2 z) ct (frame a y v) o = frame a y (decapBranch pr u ct v o) := by
  intro a ch
  have k := Figure5ExtractMacro.untouched pr u.pk u.g u.f m s y u.fallback z (fun _ : Z => ct) (enter u.pk v)
    (enter_vac _ _ _ vac) (enter_ready u.pk v)
  constructor
  · intro w db occ
    exact (decapBranch_at pr u ch ct legal v o w db).trans (k.1 _ db occ)
  · ext ⟨w,db⟩
    rw [decapBranch_at pr (patch u ch y.2 z) ch ct legal,frame_at,decapBranch_at pr u ch ct legal]
    simp only [patch,enter_frame]
    exact congrArg (fun t : Figure5ExtractReply.Ket p Z => t (clean u.pk w o.1 (keyWord p o.2),db)) k.2

end
end Frodo.Security.Figure5MeasuredCompiler

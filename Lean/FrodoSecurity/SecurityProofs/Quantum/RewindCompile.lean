import SecurityProofs.Quantum.RewindCircuit

/-! Compiling an online circuit into an initial physical block and one
physical query per oracle call. Requests and local gates are grouped into
the block before the next call, including a possible terminal block. -/
namespace Frodo.Security.QuantumPuncture.Rewind.Online.Circuit
open Rewind.Frame (Address)
open Public (Encrypt)
open Serial (Basis Table)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 400000
set_option maxRecDepth 5000
set_option synthInstance.maxSize 2000
set_option pp.maxSteps 350
attribute [local instance 2000] Classical.typeDecidableEq
variable {Z J PK M S R C K : Type} [Fintype Z] [Fintype J] [Fintype PK]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [Fintype R] [Nonempty R]
  [Fintype C] [Fintype K] [Nonempty K] [LinearOrder (Address PK M S)]

structure Compiled (enc : Encrypt PK M R C) (pk : J → PK) (h : Z → Log J) (u : Tape J S K C) where
  first : Z → List J
  last : Z → List J
  init : Physical.Block Z enc (labels pk u) (issued h) first
  body : Physical.Body Z enc (labels pk u) K first last

variable {enc : Encrypt PK M R C} {pk : J → PK} {h : Z → Log J}

theorem issued_extend (h : Z → Log J) (p : Z → Option J) :
    issued (extend h p) = Physical.advance (issued h) p := by
  funext z
  unfold issued extend Physical.advance slots
  cases p z <;> rfl

private def identityBlock (enc : Encrypt PK M R C) (pk : J → PK) (u : Tape J S K C)
    (h : Z → Log J) : Physical.Block Z enc (labels pk u) (issued h) (issued h) :=
  Physical.Block.common (LinearIsometryEquiv.refl ℂ _) (fun _ _ _ _ => rfl)

/-- Issuance changes the physical frame. Its public implementation is the
identity, as all subsequent controls receive the retained transcript. -/
private def issueBlock (enc : Encrypt PK M R C) (pk : J → PK) (u : Tape J S K C)
    (h : Z → Log J) (p : Z → Option J) :
    Physical.Block Z enc (labels pk u) (issued h) (issued (extend h p)) where
  run x r := Frame.undo x r fun z => (p z).toList
  compile := LinearIsometryEquiv.refl ℂ _
  correct x r tags v := by
    rw [issued_extend]
    exact (Physical.Block.issue (enc:=enc) (ts:=labels pk u) (issued h) p).correct x r tags v

private def beforeQuery (o : Query PK M S R C K h) {u : Tape J S K C}
    (tail : Compiled enc pk h u) : Compiled enc pk h u := by
  cases o with
  | g P retain =>
    exact ⟨issued h,tail.last,identityBlock enc pk u h,
      .next (Query.call (.g P retain)) tail.init tail.body⟩
  | hash P retain =>
    exact ⟨issued h,tail.last,identityBlock enc pk u h,
      .next (Query.call (.hash P retain)) tail.init tail.body⟩

def compile {h : Z → Log J} (B : Circuit Z S K enc pk h) (u : Tape J S K C) :
    Compiled enc pk h u :=
  match B with
  | .done _ => ⟨issued h,issued h,identityBlock enc pk u h,.done _⟩
  | .localGate U rest =>
    let tail := rest.compile u
    let gate := Physical.Block.common (enc:=enc) (ts:=labels pk u) (U.apply u) (U.frame u)
    ⟨tail.first,tail.last,gate.join tail.init,tail.body⟩
  | .query o rest => beforeQuery o (rest.compile u)
  | .request p _ rest =>
    let tail := rest.compile u
    ⟨tail.first,tail.last,(issueBlock enc pk u h p).join tail.init,tail.body⟩

theorem compile_count (B : Circuit Z S K enc pk h) (u : Tape J S K C) :
    (B.compile u).body.compile.length = B.queries := by
  induction B with
  | done => rfl
  | localGate U rest ih => exact ih
  | request p fresh rest ih => exact ih
  | query o rest ih =>
    cases o <;> exact congrArg Nat.succ ih

/-- The physical run agrees pointwise, even for arbitrary input states and
slot tapes. The tag equation is needed only for the later frame change. -/
theorem compile_run (B : Circuit Z S K enc pk h) (x : J → Address PK M S) (r : J → R)
    (f : Table PK M C S K) (u : Tape J S K C) (v : State (Basis Z PK M S R)) :
    (B.compile u).body.run x r f ((B.compile u).init.run x r v) = B.run x r f u v := by
  induction B generalizing v with
  | done => rfl
  | localGate U rest ih => exact ih (U.apply u v)
  | request p fresh rest ih => exact ih (Frame.undo x r (fun z => (p z).toList) v)
  | query o rest ih =>
    have step := ih (o.call.gate f v)
    cases o <;> exact step

end
end Frodo.Security.QuantumPuncture.Rewind.Online.Circuit

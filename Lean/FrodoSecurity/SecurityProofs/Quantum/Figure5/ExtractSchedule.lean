import SecurityProofs.Quantum.Figure5.ExtractCPA
import SecurityProofs.Quantum.Figure5.ExtractInstrument

/-! Compile a fixed post-challenge sequence of tagged reads, public
unitaries and target-controlled extraction/response blocks. A sequence can
depend on the published header, and each target can depend on the live work
register. The simulator's three private table calls are included in its
depth and query count. -/
namespace Frodo.Security.Figure5ExtractSchedule
open Frodo Figure5Profile Figure5QuantumCPA Figure5ExtractGates Figure5ExtractQuery
open Figure5ExtractPoint Figure5ExtractReply QROM QuantumPuncture
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
local instance (priority := 2000) deriveEqSchedule (p : Profile) : DecidableEq (Derive p) := Classical.typeDecidableEq _
set_option maxRecDepth 6000
set_option maxHeartbeats 500000
set_option linter.unusedSectionVars false
variable {p : Profile} {Z : Type} [Fintype Z] [LinearOrder (Derive p)]

inductive Instruction (p : Profile) (Z : Type) [Fintype Z] where
  | gate (U : Unitary (Reg p Z))
  | ask
  | decap (target : Z → Cipher p)

structure BodyCode (p : Profile) (Z : Type) [Fintype Z] where
  steps : List (List (Op p (Work p Z × Bool)))
  lastGate : List (Op p (Work p Z × Bool))

private def prefixCode (before : List (Op p (Work p Z × Bool))) : BodyCode p Z → BodyCode p Z
  | ⟨[],tail⟩ => ⟨[],before++tail⟩
  | ⟨first::rest,tail⟩ => ⟨(before++first)::rest,tail⟩

def compile (pr : Ietf.Primitives) (pk : Pub p) (d fb : Field p) (ch : Cipher p) :
    List (Instruction p Z) → BodyCode p Z
  | [] => ⟨[],[]⟩
  | .gate U::t => prefixCode [.visible U] (compile pr pk d fb ch t)
  | .ask::t => let c := compile pr pk d fb ch t; ⟨[]::c.steps,c.lastGate⟩
  | .decap target::t =>
    let c := prefixCode (finish pk d ch target) (compile pr pk d fb ch t)
    ⟨stages pr pk d fb ch target ++ c.steps,c.lastGate⟩

/-- Evaluation on the live compressed shared table before circuit compilation. -/
def run (pr : Ietf.Primitives) (pk : Pub p) (g : G₁ p) (f : F p) (fb : Field p) (ch : Cipher p) :
    List (Instruction p Z) → Figure5ExtractReply.Ket p Z → Figure5ExtractReply.Ket p Z
  | [],v => v
  | .gate U::t,v => run pr pk g f fb ch t (byDatabase (fun _ => U) v)
  | .ask::t,v => run pr pk g f fb ch t (Figure5ExtractFlag.query mode g f v)
  | .decap target::t,v => run pr pk g f fb ch t (block pr pk g f fb ch target v)

private def eval (pr : Ietf.Primitives) (pk : Pub p) (g : G₁ p) (f : F p) (ch : Cipher p)
    (c : BodyCode p Z) (v : Figure5ExtractReply.Ket p Z) :=
  prep pr pk (g pk) ch c.lastGate (execute (Figure5ExtractFlag.query mode g f) (c.steps.map (prep pr pk (g pk) ch)) v)

private theorem append_prep (pr : Ietf.Primitives) (pk : Pub p) (d : Field p) (ch : Cipher p)
    (a b : List (Op p (Work p Z × Bool))) (v : Figure5ExtractReply.Ket p Z) :
    prep pr pk d ch (a++b) v=prep pr pk d ch b (prep pr pk d ch a v) := by
  induction a generalizing v with
  | nil => rfl
  | cons u a ih => exact ih (gate pr pk d ch u v)

private theorem eval_prefix (pr : Ietf.Primitives) (pk : Pub p) (g : G₁ p) (f : F p) (ch : Cipher p)
    (a : List (Op p (Work p Z × Bool))) (c : BodyCode p Z) (v : Figure5ExtractReply.Ket p Z) :
    eval pr pk g f ch (prefixCode a c) v=eval pr pk g f ch c (prep pr pk (g pk) ch a v) := by
  rcases c with ⟨ss,tail⟩;cases ss with
  | nil => exact append_prep .. 
  | cons b bs => simp only [eval,prefixCode,List.map_cons,execute,append_prep]

theorem execute_compile (pr : Ietf.Primitives) (pk : Pub p) (g : G₁ p) (f : F p) (fb : Field p)
    (ch : Cipher p) (t : List (Instruction p Z)) (v : Figure5ExtractReply.Ket p Z) :
    eval pr pk g f ch (compile pr pk (g pk) fb ch t) v=run pr pk g f fb ch t v := by
  induction t generalizing v with
  | nil => rfl
  | cons x t ih =>
    cases x with
    | gate U => rw [compile,eval_prefix]; exact ih _
    | ask => exact ih _
    | decap target =>
      let c := compile pr pk (g pk) fb ch t
      let pre := prefixCode (finish pk (g pk) ch target) c
      let tail := execute (Figure5ExtractFlag.query (p:=p) (W:=Work p Z) mode g f)
          ((stages pr pk (g pk) fb ch target).map (prep pr pk (g pk) ch)) v
      change eval pr pk g f ch pre tail=_
      rw [eval_prefix]
      exact ih _

def publicReads : List (Instruction p Z) → ℕ
  | [] => 0
  | .ask::t => publicReads t+1
  | _::t => publicReads t

def decaps : List (Instruction p Z) → ℕ
  | [] => 0
  | .decap _::t => decaps t+1
  | _::t => decaps t

private theorem prefix_length (a : List (Op p (Work p Z × Bool))) (c : BodyCode p Z) :
    (prefixCode a c).steps.length=c.steps.length := by rcases c with ⟨ss,tail⟩;cases ss <;> rfl

theorem count (pr : Ietf.Primitives) (pk : Pub p) (d fb : Field p) (ch : Cipher p)
    (t : List (Instruction p Z)) :
    (compile pr pk d fb ch t).steps.length=publicReads t+3*decaps t := by
  induction t with
  | nil => rfl
  | cons x t ih =>
    cases x <;> simp only [compile,prefix_length,publicReads,decaps,List.length_cons,List.length_append,
      Figure5ExtractReply.length,ih] <;> omega

structure Schedule (p : Profile) (Z : Type) [Fintype Z] where
  input : State (Reg p Z)
  unit : ‖input‖=1
  instructions : List (Instruction p Z)
  accept : Finset (Reg p Z)

def circuit (pr : Ietf.Primitives) (pk : Pub p) (d fb : Field p) (ch : Cipher p) (s : Schedule p Z) :
    Circuit p (Work p Z × Bool) :=
  let c := compile pr pk d fb ch s.instructions
  ⟨s.input,s.unit,c.steps,c.lastGate,s.accept⟩

def score (pr : Ietf.Primitives) (pk : Pub p) (g : G₁ p) (f : F p) (fb : Field p)
    (ch : Cipher p) (s : Schedule p Z) (v : Figure5ExtractReply.Ket p Z) : ℝ :=
  acceptMass (Figure5ExtractPoint.visibleEvent s.accept) (run pr pk g f fb ch s.instructions v)

theorem compile_score (pr : Ietf.Primitives) (pk : Pub p) (g : G₁ p) (f : F p) (fb : Field p)
    (ch : Cipher p) (s : Schedule p Z) (v : Figure5ExtractReply.Ket p Z) :
    scoreWith (Figure5ExtractFlag.access mode) pr pk ch g f (circuit pr pk (g pk) fb ch s) v =
      score pr pk g f fb ch s v :=
  congrArg (acceptMass (Figure5ExtractPoint.visibleEvent s.accept)) (execute_compile pr pk g f fb ch s.instructions v)

end
end Frodo.Security.Figure5ExtractSchedule

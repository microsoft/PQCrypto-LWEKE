import SecurityProofs.Quantum.SparseSlotCircuit

/-! Reversible synthesis of Boolean formulas. Each counted gate flips one
target bit as a function of at most three input, constant or scratch wires.
All scratch wires start and finish at zero. -/
namespace Frodo.Security.QuantumSparseStorage.Reversible
open NormalForm.BitCircuit
set_option linter.unusedSectionVars false

inductive Shape where | nil | bit | pair (a b : Shape)

def Shape.Reg : Shape → Type
  | .nil => Unit
  | .bit => Bool
  | .pair a b => a.Reg × b.Reg

def Shape.zero : (s : Shape) → s.Reg
  | .nil => ()
  | .bit => false
  | .pair a b => (a.zero,b.zero)

def Shape.width : Shape → ℕ
  | .nil => 0
  | .bit => 1
  | .pair a b => a.width+b.width

/-- A reference to one externally supplied wire, literal, or register bit. -/
inductive Line (I : Type) : Shape → Type where
  | input (i : I) : Line I s
  | const (v : Bool) : Line I s
  | here : Line I .bit
  | left (l : Line I a) : Line I (.pair a b)
  | right (l : Line I b) : Line I (.pair a b)

def Line.get (x : I → Bool) : Line I s → s.Reg → Bool
  | .const p,_ => p
  | .input i,_ => x i
  | .here,p => p
  | .left l,p => l.get x p.1
  | .right l,p => l.get x p.2

inductive Circuit (I : Type) : Shape → Type where
  | id : Circuit I s
  | toggle (f : Bool → Bool → Bool → Bool) (a b c : Line I s) : Circuit I (.pair .bit s)
  | par (u : Circuit I a) (v : Circuit I b) : Circuit I (.pair a b)
  | seq (u v : Circuit I s) : Circuit I s
  | reverse (u : Circuit I s) : Circuit I s

def Circuit.gates : Circuit I s → ℕ
  | .id => 0
  | .toggle .. => 1
  | .par u v | .seq u v => u.gates+v.gates
  | .reverse u => u.gates

def Circuit.eval (x : I→Bool) : Circuit I s → Equiv.Perm s.Reg
  | .id => Equiv.refl _
  | .toggle f a b c =>
    let act := fun r : Bool × _ => (r.1 ^^ f (a.get x r.2) (b.get x r.2) (c.get x r.2),r.2)
    let inv : Function.Involutive act := by rintro ⟨k,r⟩; simp [act]
    ⟨act,act,inv,inv⟩
  | .par u v => (u.eval x).prodCongr (v.eval x)
  | .seq u v => (u.eval x).trans (v.eval x)
  | .reverse u => (u.eval x).symm

def layout : Expr I → Shape
  | .var _ | .bit _ => .nil
  | .lut _ a b c => .pair .bit (.pair (layout a) (.pair (layout b) (layout c)))

def result : (e : Expr I) → Line I (layout e)
  | .var i => .input i
  | .bit v => .const v
  | .lut .. => .left .here

def compute : (e : Expr I) → Circuit I (layout e)
  | .var _ | .bit _ => .id
  | .lut f a b c =>
    .seq (.par .id (.par (compute a) (.par (compute b) (compute c))))
      (.toggle f (.left (result a)) (.right (.left (result b))) (.right (.right (result c))))

theorem compute_result (x : I→Bool) (e : Expr I) :
    (result e).get x ((compute e).eval x (layout e).zero) = e.eval x := by
  induction e with
  | var | bit => rfl
  | lut f a b c ia ib ic =>
    change (false ^^ f ((result a).get x ((compute a).eval x (layout a).zero))
      ((result b).get x ((compute b).eval x (layout b).zero))
      ((result c).get x ((compute c).eval x (layout c).zero))) = _
    simp [ia,ib,ic,Expr.eval]

theorem compute_cost (e : Expr I) : (compute e).gates=e.size ∧ (layout e).width=e.size := by
  induction e with
  | var | bit => exact ⟨rfl,rfl⟩
  | lut f a b c ia ib ic =>
    simp only [compute,Circuit.gates,layout,Shape.width,Expr.size,ia.1,ib.1,ic.1,ia.2,ib.2,ic.2]
    omega

/-- Compute each subexpression once, copy its root into the output, then
run all the subexpression gates backwards. -/
def clean (e : Expr I) : Circuit I (.pair .bit (layout e)) :=
  let u : Circuit I (.pair .bit (layout e)) := .par .id (compute e)
  .seq u (.seq (.toggle (fun a _ _ => a) (result e) (.const false) (.const false)) (.reverse u))

theorem clean_eval (x : I→Bool) (e : Expr I) (out : Bool) :
    (clean e).eval x (out,(layout e).zero) = (out ^^ e.eval x,(layout e).zero) := by
  change (out ^^ (result e).get x ((compute e).eval x (layout e).zero),
    ((compute e).eval x).symm ((compute e).eval x (layout e).zero)) = _
  rw [compute_result,Equiv.symm_apply_apply]

theorem clean_cost (e : Expr I) : (clean e).gates=2*e.size+1 := by
  simp [clean,Circuit.gates,(compute_cost e).1]; omega

def layerCost [Fintype O] (F : O → Expr I) := ∑ o,(clean (F o)).gates

theorem layer_cost [Fintype O] (F : O→Expr I) :
    layerCost F = 2*(Net.layer F).size+Fintype.card O := by
  simp [layerCost,clean_cost,Net.size,Finset.sum_add_distrib,Finset.mul_sum]

/-- Independent clean output computations may all retain the same external
input. Scratch is indexed by the syntax of each output formula. -/
theorem layer_clean (F : O → Expr I) (x : I→Bool) (dst : O→Bool) (o : O) :
    (clean (F o)).eval x (dst o,(layout (F o)).zero) =
      (dst o ^^ (F o).eval x,(layout (F o)).zero) := clean_eval .. 

end Frodo.Security.QuantumSparseStorage.Reversible

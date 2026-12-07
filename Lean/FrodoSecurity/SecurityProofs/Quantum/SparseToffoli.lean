import SecurityProofs.Quantum.SparsePhysicalCell

/-! Expansion of the sparse address router's bounded-arity truth-table
gates into X, CNOT and Toffoli gates using reusable clean work bits. -/
namespace Frodo.Security.QuantumSparseStorage.Reversible
open SlotGates
set_option maxRecDepth 4000

abbrev Triple := Bool × Bool × Bool

/-- The three controls are copied into distinct scratch wires before this
fixed five-wire network acts. This also covers repeated source wires. -/
inductive Pin where | a | b | c | scratch | target
deriving DecidableEq

inductive Primitive where
  | x (t : Pin)
  | cnot (control t : Pin)
  | toffoli (left right t : Pin)

def Primitive.eval (r : Pin → Bool) : Primitive → Pin → Bool
  | .x t => Function.update r t (!r t)
  | .cnot control t => Function.update r t (r t ^^ r control)
  | .toffoli left right t => Function.update r t (r t ^^ (r left && r right))

def run (program : List Primitive) (r : Pin→Bool) := program.foldl Primitive.eval r

def mask (v : Triple) : List Primitive :=
  (if v.1 then [] else [.x .a]) ++ (if v.2.1 then [] else [.x .b]) ++
  (if v.2.2 then [] else [.x .c])

def term (v : Triple) : List Primitive :=
  mask v ++ [.toffoli .a .b .scratch,.toffoli .scratch .c .target,.toffoli .a .b .scratch] ++ (mask v).reverse

def registers (a b c t : Bool) : Pin→Bool
  | .a => a | .b => b | .c => c | .scratch => false | .target => t

private theorem term_correct (v : Triple) (a b c t : Bool) :
    run (term v) (registers a b c t)=registers a b c (t ^^ decide ((a,b,c)=v)) := by
  obtain ⟨u,v,w⟩ := v
  cases u <;> cases v <;> cases w <;> funext p <;> cases p <;> decide +revert

private theorem term_length (v : Triple) : (term v).length≤9 := by
  obtain ⟨u,v,w⟩ := v; cases u <;> cases v <;> cases w <;> decide

def assignment (v : Triple) (f : Bool→Bool→Bool→Bool) : List Primitive :=
  if f v.1 v.2.1 v.2.2 then term v else []

def table : List Triple :=
  [(false,false,false),(false,false,true),(false,true,false),(false,true,true),
   (true,false,false),(true,false,true),(true,true,false),(true,true,true)]

def compile (f : Bool→Bool→Bool→Bool) : List Primitive := table.flatMap (assignment · f)

private theorem assignment_correct (f : Bool→Bool→Bool→Bool) (v : Triple) (a b c t : Bool) :
    run (assignment v f) (registers a b c t)=
      registers a b c (t ^^ (if (a,b,c)=v then f a b c else false)) := by
  rcases v with ⟨u,v,w⟩
  by_cases eq : (a,b,c)=(u,v,w)
  · cases eq
    cases h : f a b c with
    | false => simp [assignment,h,run]
    | true => simpa [assignment,h] using term_correct (a,b,c) a b c t
  · cases h : f u v w with
    | false => simp [assignment,h,run,eq]
    | true => simpa [assignment,h,eq] using term_correct (u,v,w) a b c t

theorem synthesis_correct (f : Bool→Bool→Bool→Bool) (a b c t : Bool) :
    run (compile f) (registers a b c t) = registers a b c (t ^^ f a b c) := by
  have append_run (l m : List Primitive) (r : Pin→Bool) : run (l++m) r=run m (run l r) := List.foldl_append ..
  unfold compile table
  simp only [List.flatMap_cons,List.flatMap_nil,List.append_nil,append_run,assignment_correct]
  cases a <;> cases b <;> cases c <;> simp

/-- The three additional CNOT/X copies can be uncomputed even when the
original controls alias. The fourth scratch wire is already zero. -/
theorem clean_copies (f : Bool→Bool→Bool→Bool) (a b c t : Bool) :
    let r := run (compile f) (registers (false ^^ a) (false ^^ b) (false ^^ c) t)
    (r .a ^^ a,r .b ^^ b,r .c ^^ c,r .scratch,r .target) =
      (false,false,false,false,t ^^ f a b c) := by
  simp [synthesis_correct,registers]

private theorem each_le (f : Bool→Bool→Bool→Bool) (v : Triple) : (assignment v f).length≤9 := by
  unfold assignment; split
  · exact term_length _
  · decide

theorem synthesis_size (f : Bool→Bool→Bool→Bool) : (compile f).length≤72 := by
  have bound (l : List Triple) : (l.flatMap (assignment · f)).length≤l.length*9 := by
    induction l with
    | nil => simp
    | cons a l ih => simp only [List.flatMap_cons,List.length_append,List.length_cons,Nat.succ_mul]; have := each_le f a; omega
  exact bound table

/-- Three controls are copied from their source lines, the five-wire network
is executed, and the three copies are erased. A literal requires at most
one X gate; a wire requires one CNOT into its initially zero copy. -/
def elementary : Circuit I s → ℕ
  | .id => 0
  | .toggle f _ _ _ => 3 + (compile f).length + 3
  | .par u v | .seq u v => elementary u+elementary v
  | .reverse u => elementary u

theorem elementary_le (U : Circuit I s) : elementary U≤78*U.gates := by
  induction U with
  | id => rfl
  | toggle f _ _ _ => have := synthesis_size f; simp only [elementary,Circuit.gates]; omega
  | par u v iu iv | seq u v iu iv => simp only [elementary,Circuit.gates,Nat.mul_add]; omega
  | reverse u ih => exact ih

/-- Reinterpreting every primitive in a routing circuit preserves its
permutation, including on nonzero target registers. -/
def elementaryEval (input : I→Bool) : (U : Circuit I s) → Equiv.Perm s.Reg
  | .id => Equiv.refl _
  | .toggle f a b c =>
    let go := fun r : Bool × _ =>
      let v := run (compile f) (registers (a.get input r.2) (b.get input r.2) (c.get input r.2) r.1)
      (v .target,r.2)
    let invol : Function.Involutive go := by rintro ⟨t,r⟩; simp [go,synthesis_correct,registers]
    ⟨go,go,invol,invol⟩
  | .par u v => (elementaryEval input u).prodCongr (elementaryEval input v)
  | .seq u v => (elementaryEval input u).trans (elementaryEval input v)
  | .reverse u => (elementaryEval input u).symm

theorem elementary_exact (input : I→Bool) (U : Circuit I s) : elementaryEval input U=U.eval input := by
  induction U with
  | id => rfl
  | toggle f a b c =>
    ext ⟨t,r⟩ : 1
    exact congrArg (fun p : Pin→Bool => (p .target,r)) (synthesis_correct f (a.get input r) (b.get input r) (c.get input r) t)
  | par u v iu iv | seq u v iu iv | reverse u iu =>
    simp_all only [elementaryEval,Circuit.eval] <;> rfl

open Frodo Figure5QuantumCPA QuantumSparseHadamard
open Frodo.KEM (Profile)

def elementaryLayer [Fintype O] (f : O→NormalForm.BitCircuit.Expr I) := ∑ o,elementary (clean (f o))

private theorem elementaryLayer_le [Fintype O] (f : O→NormalForm.BitCircuit.Expr I) :
    elementaryLayer f≤78*layerCost f := by
  simp only [elementaryLayer,layerCost,Finset.mul_sum]
  exact Finset.sum_le_sum (fun i _ => elementary_le _)

def elementaryRoute (q a b : ℕ) := elementaryLayer (splitFormula q a b) + elementaryLayer (mergeFormula q a b)

theorem elementaryRoute_bound (q a b : ℕ) : elementaryRoute q a b≤78*routeBudget q a b := by
  have raw := routing_bound q a b
  have l := elementaryLayer_le (splitFormula q a b)
  have r := elementaryLayer_le (mergeFormula q a b)
  simp only [routingCost] at raw
  unfold elementaryRoute; omega

def elementaryCellCost (p : Profile) (m : ℕ) (j : Option (Word (width p))) :=
  let n := width p
  let raw := QuantumSparseHadamard.encode n j
  2*elementaryRoute m (addressWidth p) n+(tensor n).size+
    (ladder n raw.2 true raw.1 (zero n)).2+(tensor n).size

theorem elementaryCell_bound (p : Profile) (m : ℕ) (j : Option (Word (width p))) :
    elementaryCellCost p m j ≤ 156*routeBudget m (addressWidth p) (width p)+8*width p+1 := by
  have middle := (gate_synthesis (width p) 0 j).2
  have router := elementaryRoute_bound m (addressWidth p) (width p)
  dsimp only [elementaryCellCost] at middle ⊢
  omega

end Frodo.Security.QuantumSparseStorage.Reversible

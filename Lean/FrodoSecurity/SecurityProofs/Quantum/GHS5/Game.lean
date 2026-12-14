import SecurityProofs.Quantum.GHS5.Transform
import SecurityProofs.Quantum.DecapUniform

/-! An adaptive, multi-user GHS adversary. The explicit-rejection oracle
returns only a key or rejection. The history prevents forbidden requests.
All ancillary registers, public ports and measurements are finite. -/
namespace Frodo.Security.GHS5
open QuantumDecapInstrument QuantumPuncture QuantumDecapInstrument.Sequence
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 550000
set_option maxRecDepth 5000

variable {PK SK M R C S K Z : Type} {u c : ℕ}
  [Fintype R] [Nonempty R] [Fintype M] [Nonempty M] [Fintype PK]
  [Fintype S] [Fintype Z] [LinearOrder (PK × M × S)]

abbrev Slot (u c : ℕ) := Fin u × Fin c
abbrev Hash (PK M C S K : Type) := PK × M × C × S → K
abbrev Tape (u c : ℕ) (PK M C S K : Type) :=
  Hash PK M C S K × (Slot u c → M) × (Slot u c → K)
abbrev History (u : ℕ) (C S : Type) := List (Fin u × C × S)

inductive Plan (u c : ℕ) (PK M R C S K Z : Type) [Fintype Z] where
  | done (E : Finset Z)
  | gate (U : Unitary Z) (t : Plan u c PK M R C S K Z)
  | readG (P : Port (PK × M × S) R Z) (t : Plan u c PK M R C S K Z)
  | readH (P : Port (PK × M × C × S) K Z) (t : Plan u c PK M R C S K Z)
  | observe (l : Z → Z) (t : Z → Plan u c PK M R C S K Z)
  | challenge (j : Slot u c) (t : C × S × K → Plan u c PK M R C S K Z)
  | decap (i : Fin u) (ct : C) (s : S) (t : Option K → Plan u c PK M R C S K Z)

namespace Plan

/-- Each challenge may select any unused slot of its user. -/
def Bounded : Plan u c PK M R C S K Z → Finset (Slot u c) → ℕ → ℕ → ℕ → Prop
  | .done _, _, _, _, _ => True
  | .gate _ t, slots, g, h, d => Bounded t slots g h d
  | .readG _ t, slots, g, h, d => 0 < g ∧ Bounded t slots (g-1) h d
  | .readH _ t, slots, g, h, d => 0 < h ∧ Bounded t slots g (h-1) d
  | .observe _ t, slots, g, h, d => ∀ o, Bounded (t o) slots g h d
  | .challenge j t, slots, g, h, d => j ∈ slots ∧ ∀ o, Bounded (t o) (slots.erase j) g h d
  | .decap _ _ _ t, slots, g, h, d => 0 < d ∧ ∀ o, Bounded (t o) slots g h (d-1)

def forbidden (byKey : Bool) (pk : Fin u → PK) (issued : History u C S)
    (i : Fin u) (ct : C) (s : S) : Prop :=
  ∃ j, (j,ct,s) ∈ issued ∧ (if byKey then pk j = pk i else j = i)

def outcome (f : Hash PK M C S K) (p : PK) (ct : C) (s : S) (i : Option (PK × M × S)) :=
  i.map fun a => f (p,a.2.1,ct,s)

/-- All challenge draws except G are independent tapes. The algorithm
receives only the response of a slot it just requested. -/
def compile (P : STU.Base PK SK C M R) (pk : Fin u → PK) (sk : Fin u → SK)
    (z : R) (salt : Slot u c → S) (w : Tape u c PK M C S K) (b byKey : Bool) :
    Plan u c PK M R C S K Z → History u C S → Tree (PK × M × S) R Z
  | .done E, _ => .done E
  | .gate U t, l => .gate U (compile P pk sk z salt w b byKey t l)
  | .readG p t, l => .read p (compile P pk sk z salt w b byKey t l)
  | .readH p t, l => .gate (fixedQuery p w.1) (compile P pk sk z salt w b byKey t l)
  | .observe p t, l => .observe p fun o => compile P pk sk z salt w b byKey (t o) l
  | .challenge j t, l =>
    let p := pk j.1
    let m := w.2.1 j
    let s := salt j
    .draw (p,m,s) z fun r =>
      let ct := P.enc p m r
      let k := if b then w.1 (p,m,ct,s) else w.2.2 j
      compile P pk sk z salt w b byKey (t (ct,s,k)) ((j.1,ct,s)::l)
  | .decap i ct s t, l =>
    if forbidden byKey pk l i ct s then .done ∅ else
      .decap (request P (pk i) (sk i) ct s z) fun a =>
        compile P pk sk z salt w b byKey (t (outcome w.1 (pk i) ct s a)) l

end Plan

structure Adversary (u c : ℕ) (PK M R C S K Z : Type) [Fintype Z] where
  initial : (Fin u → PK) → State Z
  unit : ∀ pk, ‖initial pk‖ = 1
  plan : (Fin u → PK) → Plan u c PK M R C S K Z

def Adversary.Bounded (A : Adversary u c PK M R C S K Z) (g h d : ℕ) :=
  ∀ pk, (A.plan pk).Bounded Finset.univ g h d

end
end Frodo.Security.GHS5

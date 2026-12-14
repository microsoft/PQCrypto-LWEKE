import SecurityProofs.Quantum.RewindControl
import SecurityProofs.Quantum.RewindPort

/-! An adaptive circuit with classical challenge requests and a retained transcript. -/
namespace Frodo.Security.QuantumPuncture.Rewind.Online
open QuantumChallengeCell Finset
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 400000
set_option maxRecDepth 5000
set_option synthInstance.maxSize 2000
set_option pp.maxSteps 350
open Rewind.Frame (Address Target undo tag)
open Serial (Call Basis Coins Table Input)
open Public (Encrypt)
open QuantumDecapInstrument.Sequence (Port)
variable {Z J PK M S R C K : Type} [Fintype Z] [Fintype J] [Fintype PK]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [Fintype R] [Nonempty R]
  [Fintype C] [Fintype K] [Nonempty K] [LinearOrder (Address PK M S)]
attribute [local instance 2000] Classical.typeDecidableEq

variable {enc : Encrypt PK M R C} {pk : J → PK} {h : Z → Log J}

inductive Query (PK M S R C K : Type) (h : Z → Log J)
  | g (P : Port (Address PK M S) R Z) (keep : ∀ y z, h (P.write y z) = h z)
  | hash (P : Port (Patch.Address PK M C S) K Z) (keep : ∀ y z, h (P.write y z) = h z)

def Query.call : Query PK M S R C K h → Call Z J PK M S R C K
  | .g P keep => .g (issued h) P fun y z => congrArg slots (keep y z)
  | .hash P keep => .h (issued h) P fun y z => congrArg slots (keep y z)

def Query.charge : Query PK M S R C K h → ℕ
  | .g .. => 1
  | .hash .. => 0

theorem Query.stable (o : Query PK M S R C K h) (f : Table PK M C S K) :
    Stable h (o.call.gate f) := by
  intro p j hp v
  cases o with
  | g P keep => exact g_project P p j (fun y z => hp _ _ (keep y z)) v
  | hash P keep => exact h_project P f p j (fun y z => hp _ _ (keep y z)) v

theorem Query.sparse (o : Query PK M S R C K h) (f : Table PK M C S K)
    (D : Finset (Address PK M S)) (q : ℕ) (v : State (Basis Z PK M S R))
    (sv : Sparse.supported D q v) : Sparse.supported D (q+o.charge) (o.call.gate f v) := by
  cases o with
  | g P _ => exact g_support P sv
  | hash P _ => exact h_support P f sv

/-- A skipped request records none. A valid request consumes a fresh slot
on this component. Classical choices are retained through the final test. -/
inductive Circuit (Z S K : Type) [Fintype Z] [Fintype S] (enc : Encrypt PK M R C)
    (pk : J → PK) : (Z → Log J) → Type
  | done {h : Z → Log J} (E : Finset Z) : Circuit Z S K enc pk h
  | localGate {h : Z → Log J} (U : Control (S:=S) Z K enc pk h) (rest : Circuit Z S K enc pk h) :
      Circuit Z S K enc pk h
  | query {h : Z → Log J} (o : Query PK M S R C K h) (rest : Circuit Z S K enc pk h) :
      Circuit Z S K enc pk h
  | request {h : Z → Log J} (p : Z → Option J) (fresh : ∀ z j, p z = some j → j ∉ issued h z)
      (rest : Circuit Z S K enc pk (extend h p)) : Circuit Z S K enc pk h

namespace Circuit

def queries {h : Z → Log J} : Circuit Z S K enc pk h → ℕ
  | .done _ => 0
  | .localGate _ rest | .request _ _ rest => rest.queries
  | .query _ rest => rest.queries + 1

def gCount {h : Z → Log J} : Circuit Z S K enc pk h → ℕ
  | .done _ => 0
  | .localGate _ rest | .request _ _ rest => rest.gCount
  | .query o rest => o.charge + rest.gCount

def decision {h : Z → Log J} : Circuit Z S K enc pk h → Finset Z
  | .done E => E
  | .localGate _ rest | .request _ _ rest | .query _ rest => rest.decision

def answer (enc : Encrypt PK M R C) (pk : J → PK) (w : Coins J PK M C S K)
    (b : Bool) (j : J) (a : M × S) (r : R) : S × K × C :=
  let c := enc (pk j) a.1 r
  (a.2, if b then w.1 (pk j,a.1,c,a.2) else w.2 j,c)

/-- Online semantics. Between requests the controller receives only replies
it has already obtained. Inactive branches never evaluate the challenger. -/
def tree {h : Z → Log J} (w : Coins J PK M C S K) (b : Bool) :
    Circuit Z S K enc pk h → Log J → Tape J S K C → Tree J PK (M × S) R Z
  | .done E,_,_ => .finish (E ×ˢ univ)
  | .localGate U rest,l,u => .gate (U.apply u) (rest.tree w b l u)
  | .query o rest,l,u => .gate (o.call.gate w.1) (rest.tree w b l u)
  | .request p _ rest,l,u => .split p fun
      | none => rest.tree w b (none::l) u
      | some j => if j ∈ slots l then .finish ∅ else
          .ask j (fun a y => rest.tree w b (some j::l)
            (Function.update u j (answer enc pk w b j a y)))

theorem safe (B : Circuit Z S K enc pk h) (w : Coins J PK M C S K)
    (b : Bool) (l : Log J) (u : Tape J S K C) (q cap : ℕ) (limit : q + B.gCount ≤ cap) :
    Safe cap (slots l).toFinset q (B.tree w b l u) := by
  induction B generalizing l u q with
  | done => rw [tree]; exact .finish
  | localGate U rest ih =>
    rw [tree]
    exact .gate (fun D v => U.sparse u D q v) (ih l u q limit)
  | query o rest ih =>
    rw [tree]
    rw [gCount,← Nat.add_assoc] at limit
    exact .gate (fun D v => o.sparse w.1 D q v) (ih l u _ limit)
  | request p fresh rest ih =>
    rw [tree]
    rw [gCount] at limit
    apply Safe.split
    intro j
    cases j with
    | none => simpa only [slots,List.filterMap_cons_none,id_eq] using ih (none::l) u q limit
    | some j =>
      dsimp only
      split
      · exact .finish
      next new =>
        apply Safe.ask (by simpa only [List.mem_toFinset]) ((Nat.le_add_right ..).trans limit)
        intro a r
        have hs : slots (some j :: l) = j :: slots l := rfl
        simpa only [hs,List.toFinset_cons] using
          ih (some j::l) (Function.update u j (answer enc pk w b j a r)) q limit

/-- The same circuit in the experiment in which every slot has a fixed
coin. The reply table u is available to the simulation. Each control
accesses only tickets already issued on that history. -/
def run {h : Z → Log J} (x : J → Address PK M S) (r : J → R)
    (f : Table PK M C S K) (u : Tape J S K C) :
    Circuit Z S K enc pk h → State (Basis Z PK M S R) → State (Basis Z PK M S R)
  | .done _,v => v
  | .localGate U rest,v => rest.run x r f u (U.apply u v)
  | .query o rest,v => rest.run x r f u (o.call.gate f v)
  | .request p _ rest,v => rest.run x r f u (undo x r (fun z => (p z).toList) v)

def pay (B : Circuit Z S K enc pk h) (x : J → Address PK M S) (r : J → R)
    (f : Table PK M C S K) (u : Tape J S K C) (v : State (Basis Z PK M S R)) : ℝ :=
  QROM.acceptMass (B.decision ×ˢ univ) (B.run x r f u v)

end Circuit

end
end Frodo.Security.QuantumPuncture.Rewind.Online

import SecurityProofs.Quantum.GHS5.Project

/-! Conditional on the public keys, private decryption keys, independent H table
and encapsulation randomness except G. The interface to the caller is compiled
in Game. The internal address returned by ST.Dec stays private. -/
namespace Frodo.Security.GHS5
open QuantumDecapInstrument QuantumExtract QuantumPuncture QuantumDecapInstrument.Sequence
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 450000
set_option maxRecDepth 4000

variable {X Y Z : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z]

/-- The salt and public key of a request determine the target fibers S.
If base decryption fails, valid is false and x is unused. -/
structure Request (X Y : Type) where
  S : X → Finset Y
  x : X
  valid : Bool
  zero : Y
  fails : X → Y → Bool
  witness : ∀ i, (valid = false ∨ i ≠ x) → ∀ y ∈ S i, fails i y = true

namespace Request

def answer (r : Request X Y) (b : Bool) : Option X :=
  if r.valid && b then some r.x else none

/-- Decapsulation only tests the ciphertext predicate. In the real game
the oracle is supported on ordinary (nonblank) function tables. -/
def pred (r : Request X Y) (o : Option Y) : Bool :=
  r.valid && inFiber (r.S r.x) o

/-- The FFP challenger uses the public zero-initialized G response. -/
def verify (r : Request X Y) (o : Option Y) : Bool :=
  r.pred (some (o.getD r.zero))

def score (r : Request X Y) (i : X) (v : Ket X Y Z) : ℝ :=
  ‖cut i (fun o => r.fails i (o.getD r.zero)) v true‖^2

def Small (r : Request X Y) (ε : ℝ) : Prop :=
  ∀ x, (r.S x).card / (Fintype.card Y : ℝ) ≤ ε

end Request

inductive Tree (X Y Z : Type) [Fintype Z] where
  | done (E : Finset Z)
  | gate (U : Unitary Z) (tail : Tree X Y Z)
  | read (P : Port X Y Z) (tail : Tree X Y Z)
  | observe (l : Z → Z) (tail : Z → Tree X Y Z)
  | draw (x : X) (zero : Y) (tail : Y → Tree X Y Z)
  | decap (r : Request X Y) (tail : Option X → Tree X Y Z)

namespace Tree

/-- g counts ordinary G reads including the challenger's, d counts decapsulations. -/
def Within (ε : ℝ) : Tree X Y Z → ℕ → ℕ → Prop
  | .done _, _, _ => True
  | .gate _ t, g, d => Within ε t g d
  | .read _ t, g, d => 0 < g ∧ Within ε t (g-1) d
  | .observe _ t, g, d => ∀ i, Within ε (t i) g d
  | .draw _ _ t, g, d => 0 < g ∧ ∀ i, Within ε (t i) (g-1) d
  | .decap r t, g, d => 0 < d ∧ r.Small ε ∧ ∀ i, Within ε (t i) g (d-1)

def real : Tree X Y Z → Ket X Y Z → ℝ
  | .done E, v => QROM.acceptMass (E ×ˢ Finset.univ) v
  | .gate U t, v => real t (compute U v)
  | .read P t, v => real t (Sequence.query P v)
  | .observe l t, v => ∑ i, real (t i) (Measured.visible l v i)
  | .draw x z t, v => ∑ y, real (t y) (cut x (fun o => o.getD z) v y)
  | .decap r t, v => ∑ b, real (t (r.answer b)) (cut r.x r.pred v b)

def recorded : Tree X Y Z → Ket X Y Z → ℝ
  | .done E, v => QROM.acceptMass (E ×ˢ Finset.univ) v
  | .gate U t, v => recorded t (compute U v)
  | .read P t, v => recorded t (Sequence.query P v)
  | .observe l t, v => ∑ i, recorded (t i) (Measured.visible l v i)
  | .draw x z t, v => ∑ y, recorded (t y) (cut x (fun o => o.getD z) v y)
  | .decap r t, v => ∑ i, ∑ b, recorded (t (r.answer b)) (cut r.x r.pred (extPart r.S v i) b)

def sim : Tree X Y Z → Ket X Y Z → ℝ
  | .done E, v => QROM.acceptMass (E ×ˢ Finset.univ) v
  | .gate U t, v => sim t (compute U v)
  | .read P t, v => sim t (Sequence.query P v)
  | .observe l t, v => ∑ i, sim (t i) (Measured.visible l v i)
  | .draw x z t, v => ∑ y, sim (t y) (cut x (fun o => o.getD z) v y)
  | .decap r t, v => ∑ i, sim (t i) (extPart r.S v i)

def audit (r : Request X Y) (next : Option X → Ket X Y Z → ℝ) (i : Option X)
    (w : Ket X Y Z) : ℝ :=
  match i with
    | none => next none w
    | some j => ∑ b, if r.answer b = some j then
          next (some j) (cut r.x r.verify w b)
        else r.score j (cut r.x r.verify w b)

/-- On a miss C simply simulates rejection. On a hit it checks ST.Dec
and stops at the first discrepancy. score is the final FFP experiment,
including a fresh oracle read at the candidate input. -/
def ffp : Tree X Y Z → Ket X Y Z → ℝ
  | .done _, _ => 0
  | .gate U t, v => ffp t (compute U v)
  | .read P t, v => ffp t (Sequence.query P v)
  | .observe l t, v => ∑ i, ffp (t i) (Measured.visible l v i)
  | .draw x z t, v => ∑ y, ffp (t y) (cut x (fun o => o.getD z) v y)
  | .decap r t, v => ∑ i, audit r (fun j => ffp (t j)) i (extPart r.S v i)

end Tree

end
end Frodo.Security.GHS5

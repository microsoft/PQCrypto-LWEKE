import SecurityProofs.Quantum.RewindOne
import SecurityProofs.Quantum.RewindPotential
import SecurityProofs.Quantum.RewindFresh

/-! An adaptive decision tree. Only a request reads the hidden slot tape. -/
namespace Frodo.Security.QuantumPuncture.Rewind.Online
open QuantumChallengeCell Finset
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 400000
set_option maxRecDepth 5000
set_option synthInstance.maxSize 2000
set_option pp.maxSteps 350
variable {J PK A R Z : Type} [Fintype J] [Fintype PK] [Fintype A]
  [Fintype R] [Nonempty R] [Fintype Z]
attribute [local instance 2000] Classical.typeDecidableEq

abbrev Space (Z PK A R : Type) := Z × DB (PK × A) R

inductive Tree (J PK A R Z : Type) [Fintype PK] [Fintype A] [Fintype R] [Fintype Z] where
  | finish (E : Finset (Space Z PK A R))
  | gate (U : Unitary (Space Z PK A R)) (tail : Tree J PK A R Z)
  | split (p : Z → Option J) (next : Option J → Tree J PK A R Z)
  | ask (j : J) (next : A → R → Tree J PK A R Z)

inductive Safe (cap : ℕ) : Finset J → ℕ → Tree J PK A R Z → Prop
  | finish {D q E} : Safe cap D q (.finish E)
  | gate {D q q' U tail} (preserve : ∀ F v, Sparse.supported F q v →
      Sparse.supported F q' (U v)) (rest : Safe cap D q' tail) :
      Safe cap D q (.gate U tail)
  | split {D q p next} (rest : ∀ j, Safe cap D q (next j)) : Safe cap D q (.split p next)
  | ask {D q j next} (new : j ∉ D) (budget : q ≤ cap)
      (rest : ∀ a r, Safe cap (insert j D) q (next a r)) : Safe cap D q (.ask j next)

def project (p : Z → Option J) (j : Option J) (v : State (Space Z PK A R)) :=
  part (fun i => p i.1) j v

def Tree.play (pk : J → PK) (z : R) (swap : Bool) (t : J → A) :
    Tree J PK A R Z → State (Space Z PK A R) → ℝ
  | .finish E,v => QROM.acceptMass E v
  | .gate U tail,v => tail.play pk z swap t (U v)
  | .split p next,v => ∑ j, (next j).play pk z swap t (project p j v)
  | .ask j next,v => ∑ y, (next (t j) y).play pk z swap t
      (if swap then sampleFrame (pk j,t j) y v else honest (pk j,t j) z y v)

def Tree.fixed (pk : J → PK) (t : J → A) (r : J → R) :
    Tree J PK A R Z → State (Space Z PK A R) → ℝ
  | .finish E,v => QROM.acceptMass E v
  | .gate U tail,v => tail.fixed pk t r (U v)
  | .split p next,v => ∑ j, (next j).fixed pk t r (project p j v)
  | .ask j next,v => (next (t j) (r j)).fixed pk t r (frame (pk j,t j) (r j) v)

end
end Frodo.Security.QuantumPuncture.Rewind.Online

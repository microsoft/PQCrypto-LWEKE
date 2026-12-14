import SecurityProofs.Quantum.RewindTree
import SecurityProofs.Quantum.RewindPhysical

/-! Online controls retain the request record. Only issued replies may affect a branch. -/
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

abbrev Log (J : Type) := List (Option J)
abbrev Tape (J S K C : Type) := J → S × K × C

def slots (l : Log J) := l.filterMap id
def issued (h : Z → Log J) (z : Z) := slots (h z)
def extend (h : Z → Log J) (p : Z → Option J) (z : Z) : Log J := p z :: h z

def labels (pk : J → PK) (u : Tape J S K C) (j : J) : Target C PK S :=
  ((u j).2.2,pk j,(u j).1)

def OnLog (h : Z → Log J) (l : Log J) (v : State (Basis Z PK M S R)) : Prop :=
  ∀ z d, h z ≠ l → v (z,d) = 0

def Stable (h : Z → Log J) (U : Unitary (Basis Z PK M S R)) : Prop :=
  ∀ (p : Z → Option J) (j : Option J), (∀ z z', h z = h z' → p z = p z') →
    ∀ v, U (project p j v) = project p j (U v)

/-- A common local gate. History preservation prevents interference
between different classical requests. Locality rules out lookahead. -/
structure Control (Z K : Type) [Fintype Z] (enc : Encrypt PK M R C)
    (pk : J → PK) (h : Z → Log J) where
  apply : Tape J S K C → Unitary (Basis Z PK M S R)
  local_data : ∀ u u' l v, OnLog h l v → (∀ j ∈ slots l, u j = u' j) →
    apply u v = apply u' v
  stable : ∀ u, Stable h (apply u)
  sparse : ∀ u D q v, Sparse.supported D q v → Sparse.supported D q (apply u v)
  frame : ∀ u x r, (∀ j, tag enc (x j) (r j) = labels pk u j) → ∀ v,
    undo x r (issued h) (apply u v) = apply u (undo x r (issued h) v)

end
end Frodo.Security.QuantumPuncture.Rewind.Online

import SecurityProofs.Quantum.GHS5.CPA
import SecurityProofs.Quantum.RewindTheorem
import SecurityProofs.Quantum.RewindObserve

/-! Fresh registers of the reversible simulation. A sector stores an
immutable transcript, apart from the next cell which starts blank. -/
namespace Frodo.Security.GHS5.Compile
open QuantumDecapInstrument QuantumPuncture QuantumDecapInstrument.Sequence
open Rewind Rewind.Online
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option synthInstance.maxSize 3000
set_option maxHeartbeats 500000
set_option maxRecDepth 5000

variable {PK SK M R C S K Z : Type} {u c n : ℕ}
  [Fintype R] [Nonempty R] [Fintype M] [Nonempty M] [Fintype PK]
  [Fintype S] [Fintype Z] [LinearOrder (PK × M × S)]
  [Fintype C] [Fintype K] [Nonempty S] [Nonempty K]

abbrev Token (Z PK M S C K : Type) := Option (Z ⊕ (Option (PK × M × S) ⊕ ((C × S × K) ⊕ K)))
abbrev Mem (n : ℕ) (Z PK M S C K : Type) := Fin n → Token Z PK M S C K

def obs (z : Z) : Token Z PK M S C K := some (.inl z)
def hit (x : Option (PK × M × S)) : Token Z PK M S C K := some (.inr (.inl x))
def reply (a : C × S × K) : Token Z PK M S C K := some (.inr (.inr (.inl a)))
def key (k : K) : Token Z PK M S C K := some (.inr (.inr (.inr k)))

def Free {L V : Type} (i : Fin n) (f : (Fin n → L) → V) : Prop :=
  ∀ m a, f (Function.update m i a) = f m

def put {H X Y : Type} [Fintype H] [Fintype X] [Fintype Y] (m : H) (v : Ket X Y Z) :
    Ket X Y (H × Z) :=
  (WithLp.equiv 2 _).symm fun x => if x.1.1 = m then v (x.1.2,x.2) else 0

@[simp] theorem put_at {H X Y : Type} [Fintype H] [Fintype X] [Fintype Y] (m a : H)
    (v : Ket X Y Z) (z : Z) (d : DB X Y) :
    put m v ((a,z),d) = if a = m then v (z,d) else 0 := rfl

def filterCell {L : Type} (j : Fin n) (x : (Fin n → L) × Z) := x.1 j

def Keeps {L X Y : Type} [Fintype L] [Fintype X] [Fintype Y] (j : Fin n)
    (U : Unitary (((Fin n → L) × Z) × DB X Y)) : Prop :=
  ∀ a v, U (part (fun w => filterCell j w.1) a v) =
    part (fun w => filterCell j w.1) a (U v)

end
end Frodo.Security.GHS5.Compile

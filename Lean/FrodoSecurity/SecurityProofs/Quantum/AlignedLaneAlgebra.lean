import SecurityProofs.Quantum.AlignedDatabase

/-! Exact lane algebra, stated in the common ket carrier without asking
Lean to unify nested coercions from finite isometries. -/
namespace Frodo.Security.QuantumDecapInstrument.Aligned
open QuantumPuncture QuantumExtract Sequence
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxRecDepth 7000
set_option maxHeartbeats 220000
attribute [local instance 2000] orderedDatabaseFinite
variable {X Y Z : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z]
local notation "K0" => WithLp 2 ((Z × DB X Y) → ℂ)

def perform (g : Unitary Z) (v : K0) : K0 := compute (X:=X) (Y:=Y) (Z:=Z) g v

def fetch (q : Port X Y Z) (v : K0) : K0 := readIso (X:=X) (Y:=Y) (Z:=Z) q v

def fstack (xs : List (X × Y)) (v : K0) : K0 := frameIso (X:=X) (Y:=Y) (Z:=Z) xs v

def changeBasis (v : K0) : K0 := changeIso (X:=X) (Y:=Y) (Z:=Z) v

def typedRead (q : Port X Y Z) (v : K0) : K0 := Sequence.query (X:=X) (Y:=Y) (Z:=Z) q v

def readMiss (q : Port X Y Z) (xs : List (X × Y)) (v : K0) : Prop :=
  ∀ entry ∈ xs, ∀ z, q.address z = entry.1 → ∀ db, v (z,db) = 0

local notation "G0" => perform (X:=X) (Y:=Y) (Z:=Z)
local notation "R0" => fetch (X:=X) (Y:=Y) (Z:=Z)
local notation "A0" => fstack (X:=X) (Y:=Y) (Z:=Z)
local notation "C0" => changeBasis (X:=X) (Y:=Y) (Z:=Z)

private theorem frames_gate (g : Unitary Z) (xs : List (X × Y)) (v : K0) :
    G0 g (A0 xs v) = A0 xs (G0 g v) := by
  unfold perform fstack
  simpa only [liftWork_eq] using (lift_frames (X:=X) (Y:=Y) (Z:=Z) g xs v)

private theorem frames_fetch (q : Port X Y Z) (xs : List (X × Y)) (v : K0) (off : readMiss q xs v) :
    R0 q (A0 xs v) = A0 xs (R0 q v) := by
  unfold fetch fstack
  exact read_frames (X:=X) (Y:=Y) (Z:=Z) q xs v off

private theorem change_gate (g : Unitary Z) (v : K0) : G0 g (C0 v) = C0 (G0 g v) := by
  unfold perform changeBasis
  simpa only [liftWork_eq] using (lift_change (X:=X) (Y:=Y) (Z:=Z) g v)

private theorem change_fetch (q : Port X Y Z) (v : K0) : typedRead q (C0 v) = C0 (R0 q v) := by
  unfold typedRead changeBasis fetch
  exact read_change_inv (X:=X) (Y:=Y) (Z:=Z) q v

/-- All-state identity on the miss of the middle read. -/
theorem lane_algebra (pre post left : Unitary Z) (q : Port X Y Z) (xs : List (X × Y)) (v : K0)
    (off : readMiss q xs (G0 pre v))
    (same : G0 left (R0 q (G0 pre v)) = G0 post (R0 q (G0 pre v))) :
    G0 left (R0 q (G0 pre (A0 xs v))) = A0 xs (G0 post (R0 q (G0 pre v))) := by
  rw [frames_gate pre,frames_fetch q xs (G0 pre v) off,frames_gate left,same]

/-- Exact change of coordinates for the ordinary shared-table lane. -/
theorem lane_basis (pre post : Unitary Z) (q : Port X Y Z) (v : K0) :
    G0 post (typedRead q (G0 pre (C0 v))) = C0 (G0 post (R0 q (G0 pre v))) := by
  simp only [change_gate,change_fetch]

end
end Frodo.Security.QuantumDecapInstrument.Aligned

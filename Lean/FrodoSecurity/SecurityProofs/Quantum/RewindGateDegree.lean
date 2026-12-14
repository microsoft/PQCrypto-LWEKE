import SecurityProofs.Quantum.RewindBatch
import SecurityProofs.Quantum.LimitedQuery

/-! Table dependence of an oracle layer and its inverse. Only H calls
inspect a table entry. All other gates in the reference script have
matrix entries independent of the sampled H table. -/
namespace Frodo.Security.QuantumPuncture.Rewind.Degree
open QuantumLimitedTables (Local)
open Rewind.Frame Serial
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 250000
set_option maxRecDepth 3500
set_option synthInstance.maxSize 2000
set_option pp.maxSteps 300
variable {X Y I : Type} [Fintype I]
attribute [local instance 2000] Classical.typeDecidableEq

def Gate (n : ℕ) (U : (X → Y) → Unitary I) : Prop :=
  ∀ i j, Local X Y n (fun f => U f (EuclideanSpace.single j 1) i)

variable {n m : ℕ} {U V : (X → Y) → Unitary I}

theorem Gate.constant (U : Unitary I) : Gate (X:=X) (Y:=Y) 0 (fun _ => U) :=
  fun _ _ => QuantumLimitedTables.constant _ _

theorem Gate.apply (a : Gate n U) (v : (X → Y) → State I) (p : ℕ)
    (loc : ∀ i, Local X Y p (fun f => v f i)) (i : I) :
    Local X Y (n+p) (fun f => U f (v f) i) := by
  simp_rw [QuantumExtract.matrix_action]
  exact QuantumLimitedTables.sum _ _ _ (fun j _ => QuantumLimitedTables.prod (a i j) (loc j))

theorem Gate.trans (a : Gate n U) (b : Gate m V) :
    Gate (n+m) (fun f => (U f).trans (V f)) := by
  intro i j
  rw [Nat.add_comm]
  exact b.apply (fun f => U f (EuclideanSpace.single j 1)) n (fun k => a k j) i

theorem Gate.symm (a : Gate n U) : Gate n (fun f => (U f).symm) := by
  intro i j
  have inverse (f : X → Y) :
      (U f).symm (EuclideanSpace.single j 1) i = star (U f (EuclideanSpace.single i 1) j) := by
    have h := (U f).inner_map_map (EuclideanSpace.single i 1) ((U f).symm (EuclideanSpace.single j 1))
    rw [LinearIsometryEquiv.apply_symm_apply, EuclideanSpace.inner_single_left,
      EuclideanSpace.inner_single_right, map_one, one_mul, one_mul] at h
    exact h.symm
  simp_rw [inverse]
  exact QuantumLimitedTables.conj (a j i)

variable {Z J PK M S R C K : Type} [Fintype Z] [Fintype J] [Fintype PK]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [Fintype R] [Nonempty R]
  [Fintype C] [Fintype K] [Nonempty K] [LinearOrder (Address PK M S)]

private theorem call (c : Call Z J PK M S R C K) : Gate 1 (fun f => c.gate f) := by
  cases c with
  | g js P retain => exact fun _ _ => QuantumLimitedTables.constant _ _
  | h js P retain =>
    rintro ⟨z,d⟩ j
    let w : State (Basis Z PK M S R) := EuclideanSpace.single j 1
    exact Local.entry {P.address z} (by simp)
      (fun y => w ((P.write (y ⟨P.address z,by simp⟩)).symm z,d))

/-- Grouping lanes reduces depth. The table-degree bound still counts
one entry per lane, irrespective of grouping. -/
theorem combine (ops : List (Op Z J PK M S R C K)) :
    Gate ops.length (fun f => Batch.combine (Batch.reference f) ops) := by
  induction ops with
  | nil => exact Gate.constant _
  | cons op ops ih =>
    have here := ((call op.call).trans (Gate.constant op.after)).trans
      (Gate.constant (Batch.prepare ops))
    rw [List.length_cons,Nat.add_comm]
    exact here.trans ih

end
end Frodo.Security.QuantumPuncture.Rewind.Degree

import SecurityProofs.Quantum.SparseSlotCost

/-! Composition of reversible fixed-slot routing with the synthesized
single-cell Frodo decompression. The theorem compares amplitudes of the
actual sparse gate, including superpositions of different stored values. -/
namespace Frodo.Security.QuantumSparseStorage.SlotGates
open Frodo Figure5Profile Figure5QuantumCPA QuantumSparseHadamard QuantumPuncture QuantumExtract
open NormalForm.BitCircuit
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxRecDepth 5000
set_option maxHeartbeats 250000

abbrev Banks (p : Profile) (m : ℕ) :=
  (TableBits m (addressWidth p) (width p)→Bool) × (PartBits m (addressWidth p) (width p)→Bool)

private def cellWord (p : Profile) (j : Option (Word (width p))) :=
  value (profileValue p) (j.map (pairBits p).symm)

private def rowBlock (p : Profile) (m : ℕ) (x : Derive p) (state : Banks p m→ℂ) (out : Banks p m)
    (j : Option (Word (width p))) : ℂ :=
  letI := profileOrder p
  let key := wires ((profileAddress p).encode x)
  let s := move key out
  state ((move key).symm (s.1,Sum.elim (cellWord p j) (fun i => s.2 (.inr i))))

/-- Amplitude at the given index of the routed value register. Both Hadamard
layers are executed on this register between a forward and inverse address move. -/
def physicalCell (p : Profile) (m : ℕ) (x : Derive p) (state : Banks p m→ℂ) (out : Banks p m)
    (j : Option (Word (width p))) : ℂ :=
  let T := tensor (width p)
  let ψ := rowBlock p m x state out
  enabledLayer T ((enabledLayer T ψ) ∘ Equiv.swap none (some (zero (width p)))) j

def cellCost (p : Profile) (m : ℕ) (j : Option (Word (width p))) :=
  let n := width p
  let raw := QuantumSparseHadamard.encode n j
  2*routingCost m (addressWidth p) n + (tensor n).size + (ladder n raw.2 true raw.1 (zero n)).2 + (tensor n).size

/-- Gate and amplitude theorem on all canonical table basis indices that
fit q records. The extra slot allows a single-cell update on previously
unoccupied addresses. The input amplitude can include arbitrary other
registers by taking a slice at a fixed value of those registers. -/
theorem physicalCell_exact (p : Profile) (q : ℕ) (x : Derive p) :
    letI := profileOrder p
    ∀ (r : Register (Derive p) (Pair p)) (_ : r.val.length≤q)
      (ψ : State (Register (Derive p) (Pair p))) (raw : Banks p (q+1)→ℂ)
      (_ : ∀ s : Register (Derive p) (Pair p), s.val.length≤q+1 →
        raw (packed (q+1) (profileAddress p) (profileValue p) s,fun _=>false)=ψ s),
      let j := (decode r x).map (pairBits p)
      let out := (packed (q+1) (profileAddress p) (profileValue p) r,fun _=>false)
      physicalCell p (q+1) x raw out j = sparseCell x (decompress (Pair p)) ψ r ∧
      cellCost p (q+1) j ≤ 2*routeBudget (q+1) (addressWidth p) (width p)+8*width p+1 := by
  letI := profileOrder p
  intro r cap ψ raw agree j out
  let cx := profileAddress p
  let cy := profileValue p
  let slice : Cell (Pair p) := (WithLp.equiv 2 _).symm (fun y => ψ (write r x y))
  have block (i : Option (Word (width p))) :
      rowBlock p (q+1) x raw out i = slice (i.map (pairBits p).symm) := by
    dsimp only [rowBlock]
    rw [show move (wires (cx.encode x)) out = (fun _=>false,Sum.elim (value cy (decode r x))
      (packed (q+1) cx cy (write r x none))) from move_correct cx cy x r (by omega)]
    change raw ((move (wires (cx.encode x))).symm (fun _=>false,
      Sum.elim (value cy (i.map (pairBits p).symm)) (packed (q+1) cx cy (write r x none))))=_
    rw [reverse_correct cx cy x r _ (by omega)]
    exact agree _ ((length_store ..).trans (by omega))
  have eval := profile_cell p slice (decode r x)
  have acted : sparseCell x (decompress (Pair p)) ψ r=decompress (Pair p) slice (decode r x) := by
    rw [sparseCell_at,matrix_action]; rfl
  constructor
  · rw [acted,←eval]
    change enabledLayer _ ((enabledLayer _ _) ∘ _) j=cellCircuit _ _ j
    have layerEq (v : Option (Word (width p)) → ℂ) :
        enabledLayer (tensor (width p)) v = QuantumSparseHadamard.layer (width p) v := by
      funext t; cases t with
      | none => rfl
      | some i => exact tensor_eval _ _ i
    rw [layerEq,layerEq,show rowBlock p (q+1) x raw out = _ from funext block]; rfl
  · have cost := (gate_synthesis (width p) ((WithLp.equiv 2 _).symm (rowBlock p (q+1) x raw out)) j).2
    have route := routing_bound (q+1) (addressWidth p) (width p)
    dsimp only [cellCost] at cost ⊢
    omega

end
end Frodo.Security.QuantumSparseStorage.SlotGates

import SecurityProofs.Quantum.SparseSlotAccess
import SecurityProofs.Quantum.SparseHadamardGates

/-! Profile bit layouts and gate counts for sparse coherent cell access. -/
namespace Frodo.Security.QuantumSparseStorage.SlotGates
open NormalForm.BitCircuit Reversible
open private storeBit_size readWire_zero from SecurityProofs.Quantum.SparseSlotCircuit
set_option linter.unusedSectionVars false
variable {X Y : Type} {a b q : ℕ} [LinearOrder X]

def slotWidth (a b : ℕ) := a+b+2

def routeBudget (q a b : ℕ) :=
  2*((b+1)*(q*(2*a+4)) + 2 * ((q*slotWidth a b)*(q*(2*a+10)))) + 2*(q*slotWidth a b) + (b+1)

abbrev routingCost (q a b : ℕ) :=
  layerCost (splitFormula q a b) + layerCost (mergeFormula q a b)

private theorem card_table (q a b : ℕ) : Fintype.card (TableBits q a b) = q*slotWidth a b := by
  simp only [TableBits,Slot,Val,slotWidth,Fintype.card_prod,Fintype.card_sum,Fintype.card_unit,Fintype.card_fin]; ring

private theorem card_val (b : ℕ) : Fintype.card (Val b)=b+1 := by simp [Val,Nat.add_comm]

theorem routing_bound (q a b : ℕ) : routingCost q a b≤routeBudget q a b := by
  have general := storeCircuit_size q q a b
  have lookup := lookupCircuit_size q a b
  have deletion : (∑ p : TableBits q a b, (storeBit (keyWire q a b) (fun _=>.bit false) p.2 p.1 (readWire q a b)).size)
      ≤ (q*slotWidth a b)*(q*(2*a+10)) := by
    apply (Finset.sum_le_sum (g:=fun _ => q*(2*a+10)) (fun p _ => ?_)).trans_eq
    · simp only [Finset.sum_const,Finset.card_univ,card_table,nsmul_eq_mul,Nat.cast_id]
    · exact (storeBit_size _ _ p.2 (fun _=>rfl) (fun _=>rfl) p.1 _ (readWire_zero q a b)).trans (Nat.mul_le_mul_right _ p.1.isLt)
  simp only [routingCost,layer_cost,routeBudget,Net.size,Fintype.sum_sum_type,PartBits,Fintype.card_sum,
    card_table,card_val,splitFormula,mergeFormula]
  change (∑ k, (lookupBit (keyWire q a b) k q (readWire q a b)).size) ≤ _ at lookup
  change (∑ p : TableBits q a b, (storeBit (keyWire q a b) (valWire q a b) p.2 p.1 (readWire q a b)).size)
      ≤ (q*slotWidth a b)*(q*(2*a+10)) at general
  rw [Fintype.sum_sum_type] at lookup
  simp only [Fintype.card_unit,Fintype.card_fin]
  omega

private theorem encode_injective (cx : Address X a) : Function.Injective cx.encode := by
  intro x y e
  rcases lt_trichotomy x y with h|h|h
  · have t := cx.order x y; rw [e] at t; simp [BitVec.ult,h] at t
  · exact h
  · have t := cx.order y x; rw [e] at t; simp [BitVec.ult,h] at t

private theorem value_injective {cy : Y→BitVec b} (inj : Function.Injective cy) : Function.Injective (value cy) := by
  intro x y he
  cases x <;> cases y
  · rfl
  · exact False.elim (Bool.false_ne_true (congrFun he (.inl ())))
  · exact False.elim (Bool.false_ne_true (congrFun he (.inl ())).symm)
  · congr 1; apply inj; apply BitVec.eq_of_getLsbD_eq; intro n hn; exact congrFun he (.inr ⟨n,hn⟩)

private theorem row_injective (cx : Address X a) {cy : Y→BitVec b} (inj : Function.Injective cy) :
    Function.Injective (row cx cy) := by
  intro x y he
  cases x <;> cases y
  · rfl
  · exact False.elim (Bool.false_ne_true (congrFun he (.inl ())))
  · exact False.elim (Bool.false_ne_true (congrFun he (.inl ())).symm)
  · congr 1
    apply Prod.ext
    · apply encode_injective cx
      apply BitVec.eq_of_getLsbD_eq; intro n hn; exact congrFun he (.inr (.inl ⟨n,hn⟩))
    · apply value_injective inj; funext k; exact congrFun he (.inr (.inr k))

theorem packed_injective (cx : Address X a) {cy : Y→BitVec b} (inj : Function.Injective cy) :
    Function.Injective (fun r : {s : Register X Y // s.val.length≤q} => packed q cx cy r.val) := by
  intro r s he
  apply Subtype.ext; apply Subtype.ext; apply List.ext_getElem?
  intro i
  by_cases hi : i<q
  · apply row_injective cx inj; funext k; exact congrFun he (⟨i,hi⟩,k)
  · rw [List.getElem?_eq_none (by omega : r.val.val.length ≤ i),List.getElem?_eq_none (by omega : s.val.val.length ≤ i)]

open Frodo Figure5Profile Figure5QuantumCPA QuantumSparseHadamard
open Frodo.KEM (Profile)
noncomputable section

def addressWidth (p : Profile) := 8*p.secBytes+(8*p.secBytes+8*p.saltBytes)

private def octets (n : ℕ) := (SeededEncryption.bytesEquiv n).symm.trans (bytesBits n)

def addressIndex (p : Profile) : Derive p ≃ Fin (2^addressWidth p) :=
  ((octets p.secBytes).prodCongr (((octets p.secBytes).prodCongr (octets p.saltBytes)).trans (appendWord _ _))).trans
    ((appendWord _ _).trans (finWord _).symm)

/-- The abstract theorem permits any linear address order. This instance
uses the unsigned value of the concrete three-field encoding. -/
def profileOrder (p : Profile) : LinearOrder (Derive p) :=
  LinearOrder.lift' (addressIndex p) (addressIndex p).injective

def profileAddress (p : Profile) : @Address (Derive p) (profileOrder p) (addressWidth p) :=
  by
    letI := profileOrder p
    exact ⟨fun x => BitVec.ofFin (addressIndex p x), fun _ _=>rfl⟩

def profileValue (p : Profile) (y : Pair p) : BitVec (width p) :=
  BitVec.ofFin ((finWord _).symm (pairBits p y))

theorem profileValue_injective (p : Profile) : Function.Injective (profileValue p) :=
  fun _ _ h => (pairBits p).injective ((finWord _).symm.injective (congrArg BitVec.toFin h))

/-- For each Frodo profile, physical routing into and out of an addressed
cell has polynomial gate cost. Each used Boolean gate has one target and
at most three controls. The payload gate has the separate Hadamard bound. -/
theorem profile_routing (p : Profile) (q : ℕ) :
    letI := profileOrder p
    let addr := profileAddress p
    let data := profileValue p
    Function.Injective (fun r : {s : Register (Derive p) (Pair p) // s.val.length≤q+1} =>
      packed (q+1) addr data r.val) ∧
    routingCost (q+1) (addressWidth p) (width p) ≤ routeBudget (q+1) (addressWidth p) (width p) ∧
    ∀ (r : Register (Derive p) (Pair p)) (x : Derive p) (o : Option (Pair p)), r.val.length≤q →
      move (wires (addr.encode x)) (packed (q+1) addr data r,fun _=>false) =
        (fun _=>false,Sum.elim (value data (decode r x)) (packed (q+1) addr data (write r x none))) ∧
      (move (wires (addr.encode x))).symm (fun _=>false,Sum.elim (value data o) (packed (q+1) addr data (write r x none))) =
        (packed (q+1) addr data (write r x o),fun _=>false) := by
  letI := profileOrder p
  exact ⟨packed_injective (profileAddress p) (profileValue_injective p),routing_bound ..,
    fun r x o cap => ⟨move_correct _ _ x r (by omega),reverse_correct _ _ x r o (by omega)⟩⟩

end
end Frodo.Security.QuantumSparseStorage.SlotGates

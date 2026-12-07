import CRef_to_Lean.CallerHeapInline
import CRef_to_Lean.LinkedDecap

namespace Frodo.KEM.Caller.Heap

private theorem map_offsets {α : Type} (r c : Nat) (f : Nat → α) :
    (List.range (r*c)).map f =
      (List.finRange r).flatMap fun i => (List.finRange c).map fun j => f (i.val*c+j.val) := by
  induction r with
  | zero => simp
  | succ r ih =>
    rw [Nat.succ_mul, List.range_add, List.map_append, List.finRange_succ_last,
      List.flatMap_append, List.flatMap_map, List.flatMap_singleton, ih]
    simp only [Function.comp_def, Fin.coe_castSucc, Fin.val_last, List.map_map]
    congr 1
    apply List.ext_getElem <;> simp

private theorem word_at (r c : Nat) (a : List UInt8) (i : Fin r) (j : Fin c) :
    loadWord a (i.val*c+j.val) = physicalWords r c a i j := by
  unfold loadWord
  rw [c_load16_value]
  rfl

private theorem all_cells (P : Nat → Prop) (r c : Nat) :
    (∀ k < r*c, P k) ↔ ∀ (i : Fin r) (j : Fin c), P (i.val*c+j.val) := by
  constructor
  · intro h i j
    apply h
    have limit := Nat.mul_le_mul_right c i.isLt
    have col := j.isLt
    rw [Nat.succ_mul] at limit
    omega
  · intro h k hk
    have positive : 0 < c := by
      cases c <;> simp_all
    have idx : k/c < r := (Nat.div_lt_iff_lt_mul positive).2 hk
    have x := h ⟨k/c,idx⟩ ⟨k%c,Nat.mod_lt _ positive⟩
    simpa only [Nat.mul_comm (k/c) c, Nat.div_add_mod] using x

/-- Interpret CBMC's flat-memory entry predicate on four little-endian byte
objects as the acceptance predicate used by the Lean decapsulation proof. -/
theorem linear_acceptance {p : Profile} (a b c d : List UInt8) :
    ((∀ k < 8*p.n, (loadWord a k).toNat = (loadWord b k).toNat % (2^p.d)) ∧
      (∀ k < 64, loadWord c k = loadWord d k)) ↔
    rawTailAccepts p (physicalWords 8 p.n a) (physicalWords 8 p.n b)
      (physicalWords 8 8 c) (physicalWords 8 8 d) := by
  change (_ ∧ (∀ k < 8*8, _)) ↔ _
  rw [all_cells _ 8 p.n, all_cells _ 8 8]
  simp only [rawTailAccepts, word_at]

theorem scalarStep_verify_bytes {σ : Type} (ext : HelperStep σ) (s : σ)
    (r c : Nat) (a b : List UInt8) :
    octets ((scalarStep ext s "ct_verify" [.bytes a,.bytes b,.scalar (r*c)] 1).2) =
      [UInt8.ofBitVec (Selection.verify
        (rawPairs (physicalWords r c a) (physicalWords r c b)))] := by
  simp only [scalarStep, octets, Vector.replicate, Array.toList_replicate, List.replicate_one]
  rw [map_offsets r c, rawPairs]
  congr 2
  apply congrArg Selection.verify
  apply congrArg (List.flatMap · (List.finRange r))
  funext i
  apply congrArg (List.map · (List.finRange c))
  funext j
  rw [word_at r c a i j, word_at r c b i j]

theorem scalarStep_select_bytes {σ : Type} (ext : HelperStep σ) (s : σ)
    (n : Nat) (a b : List UInt8) (mask : UInt8)
    (ha : a.length = n) (hb : b.length = n) (hm : mask = 0 ∨ mask = 255) :
    octets ((scalarStep ext s "ct_select" [.bytes a,.bytes b,.scalar n,.bytes [mask]] n).2) =
      if mask = 0 then a else b := by
  rcases hm with rfl | rfl
  · simp only [if_pos rfl]
    apply List.ext_getElem
    · simp [scalarStep, octets, ha]
    · intro k hk hk'
      simp [scalarStep, octets, Selection.selectByte, BitVec.allOnes_and]
      change ((255 : UInt8) &&& (a[k]?.getD 0)) = a[k]
      rw [List.getElem?_eq_getElem (by simpa using hk')]
      change UInt8.ofBitVec ((BitVec.allOnes 8) &&& a[k].toBitVec) = a[k]
      rw [BitVec.allOnes_and]
  · rw [if_neg (by decide : (255 : UInt8) ≠ 0)]
    apply List.ext_getElem
    · simp [scalarStep, octets, hb]
    · intro k hk hk'
      simp [scalarStep, octets, Selection.selectByte, BitVec.allOnes_and]
      change ((255 : UInt8) &&& (b[k]?.getD 0)) = b[k]
      rw [List.getElem?_eq_getElem (by simpa using hk')]
      change UInt8.ofBitVec ((BitVec.allOnes 8) &&& b[k].toBitVec) = b[k]
      rw [BitVec.allOnes_and]

end Frodo.KEM.Caller.Heap

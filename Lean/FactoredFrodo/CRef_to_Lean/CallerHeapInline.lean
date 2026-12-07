import CRef_to_Lean.CallerHeapProof

namespace Frodo.KEM.Caller.Heap

private def getByte (data : List UInt8) (i : Nat) : UInt8 := data[i]?.getD 0

/-- Load the word at the indicated index from actual little-endian bytes. -/
def loadWord (data : List UInt8) (i : Nat) : BitVec 16 :=
  c_load16 (getByte data (2*i)) (getByte data (2*i+1))

def storePart (w : BitVec 16) (b : Nat) : UInt8 :=
  UInt8.ofNat (w.toNat / 256^(b%2))

/-- Project the in-place loop word-by-word. Each iteration reads and writes
only its own aligned word, so its output can be evaluated in index order. -/
def reduceBuffer (d : Nat) (data : List UInt8) (size : Nat) : Bytes size :=
  Vector.ofFn fun i => storePart (loadWord data (i.val/2) &&& BitVec.ofNat 16 (2^d-1)) i.val

def promotedOr (a b : UInt8) : UInt8 :=
  UInt8.ofBitVec (((a.toBitVec.signExtend 32) ||| (b.toBitVec.signExtend 32)).setWidth 8)

theorem promotedOr_value (a b : UInt8) : promotedOr a b = UInt8.ofBitVec (a.toBitVec ||| b.toBitVec) := by
  unfold promotedOr
  congr 1
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp [BitVec.getElem_signExtend,BitVec.getLsbD_signExtend,BitVec.getLsbD_or,BitVec.getLsbD_setWidth,hi,show i<32 by omega]

/-- Replace comparison, key selection, integer mask combination and the
in-place reduction by the C expressions and folds on the actual raw bytes.
All other calls continue to use the supplied interpreter. -/
def scalarStep {σ} (external : HelperStep σ) : HelperStep σ := fun state name args n =>
  match name, args with
  | "frodo_reduce_q", [.bytes a,.scalar _,.scalar d] => (state,reduceBuffer d a n)
  | "ct_verify", [.bytes a,.bytes b,.scalar count] =>
    let pairs := (List.range count).map fun i => (loadWord a i,loadWord b i)
    (state,Vector.replicate n (UInt8.ofBitVec (Selection.verify pairs)))
  | "mask_or", [.bytes [a],.bytes [b]] => (state,Vector.replicate n (promotedOr a b))
  | "ct_select", [.bytes a,.bytes b,.scalar _,.bytes [mask]] =>
    (state,Vector.ofFn fun i => UInt8.ofBitVec (Selection.selectByte mask.toBitVec
      (getByte a i.val).toBitVec (getByte b i.val).toBitVec))
  | _,_ => external state name args n

theorem reduceBuffer_words (p : Profile) (data : List UInt8) (r c : Nat) :
    matrixBytes (octets (reduceBuffer p.d data (2*(r*c))))
      (maskWords p (physicalWords r c data)) := by
  refine ⟨by simp [octets],?_⟩
  intro i j
  let k := i.val*c+j.val
  have hk : k < r*c := by
    have hj := j.isLt
    have hi := i.isLt
    have h := Nat.mul_le_mul_right c (show i.val+1 ≤ r by omega)
    simp [Nat.add_mul] at h
    dsimp [k]; omega
  have lo : 2*k < 2*(r*c) := by omega
  have hi : 2*k+1 < 2*(r*c) := by omega
  let w := loadWord data k &&& referenceMask p
  have repr : w = maskWords p (physicalWords r c data) i j := by
    simp [w,loadWord,getByte,c_load16_value,maskWords,physicalWords,k]
  change BitVec.ofNat 16 (((octets (reduceBuffer p.d data (2*(r*c))))[2*k]?.getD 0).toNat +
    256*((octets (reduceBuffer p.d data (2*(r*c))))[2*k+1]?.getD 0).toNat) = _
  have atByte (ix : Nat) (bound : ix < 2*(r*c)) :
      (octets (reduceBuffer p.d data (2*(r*c))))[ix]?.getD 0 =
        storePart (loadWord data (ix/2) &&& referenceMask p) ix := by
    simp [octets,reduceBuffer,referenceMask,bound,Vector.getElem?_eq_getElem]
  rw [atByte _ lo,atByte _ hi,← repr]
  have k1 : (2*k+1)/2 = k := by omega
  have k0 : (2*k)/2 = k := by omega
  rw [k1,k0]
  change BitVec.ofNat 16 ((storePart w (2*k)).toNat + 256*(storePart w (2*k+1)).toNat) = w
  have he : (2*k)%2 = 0 := by omega
  have ho : (2*k+1)%2 = 1 := by omega
  have hw := w.isLt
  apply BitVec.eq_of_toNat_eq
  simp [storePart,he,ho,UInt8.toNat_ofNat,BitVec.toNat_ofNat]
  omega

end Frodo.KEM.Caller.Heap

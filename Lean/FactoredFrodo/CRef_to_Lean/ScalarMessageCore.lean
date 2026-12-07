import CRef_to_Lean.LinkedMatrix
import CRef_to_Lean.CallerHeapInline

namespace Frodo.KEM.Caller.Heap

def inputMessage (p : Profile) (data : List UInt8) : Bytes p.secBytes :=
  Vector.ofFn fun i => (data[i.val]?).getD 0

@[simp] theorem inputMessage_octets (p : Profile) (m : Bytes p.secBytes) :
    inputMessage p (octets m) = m := by
  apply Vector.ext
  intro i hi
  simp [inputMessage, octets, hi, Vector.getElem?_eq_getElem]

/-- Write the encoder's shifted, masked row chunk to its uint16_t slot. -/
def messageWord16 (p : Profile) (msg : Bytes p.secBytes) (r c : Fin 8) : BitVec 16 :=
  BitVec.ofNat 16 (((LinkedMatrix.cShift p.b (LinkedMatrix.rowWord p msg r) c.val
    &&& (2^p.b-1)) <<< (p.d-p.b)) % 65536)

theorem messageWord16_eq (p : Profile) (msg : Bytes p.secBytes) (r c : Fin 8) :
    messageWord16 p msg r c = (encode p msg r c).setWidth 16 := by
  rw [← LinkedMatrix.encoded_word_eq]
  simp only [messageWord16, LinkedMatrix.encodedWord, LinkedMatrix.cEncode_eq,
    Encoding.encode]
  apply BitVec.eq_of_toNat_eq
  simp only [BitVec.toNat_setWidth, BitVec.toNat_ofNat]
  generalize LinkedMatrix.rowWord p msg r / 2 ^ (p.b*c.val) = x
  obtain ⟨l, v, g⟩ := p
  cases l <;> simp only [Profile.d, Profile.b, Nat.reduceSub, Nat.reducePow] <;> omega

/-- The reference C adds promoted halfwords, masks modulo q, and stores
the low 16 bits. This output is a canonical representative also at D=15. -/
def addHalfword (p : Profile) (a b : BitVec 16) : BitVec 16 :=
  (((a.setWidth 32 + b.setWidth 32) &&& BitVec.ofNat 32 (2^p.d-1)).setWidth 16)

def subHalfword (p : Profile) (a b : BitVec 16) : BitVec 16 :=
  (((a.setWidth 32 - b.setWidth 32) &&& BitVec.ofNat 32 (2^p.d-1)).setWidth 16)

theorem addHalfword_eq (p : Profile) (a b : BitVec 16) :
    addHalfword p a b = (a.setWidth p.d + b.setWidth p.d).setWidth 16 := by
  have hm : 2^p.d-1 < 2^32 := by
    obtain ⟨l,v,g⟩ := p
    cases l <;> simp only [Profile.d] <;> decide
  apply BitVec.eq_of_toNat_eq
  simp only [addHalfword, BitVec.toNat_setWidth, BitVec.toNat_and, BitVec.toNat_add,
    BitVec.toNat_ofNat, Nat.mod_eq_of_lt hm, Nat.and_two_pow_sub_one_eq_mod]
  have ha := a.isLt
  have hb := b.isLt
  obtain ⟨l,v,g⟩ := p
  cases l <;> simp only [Profile.d, Nat.reducePow] at * <;> omega

theorem subHalfword_eq (p : Profile) (a b : BitVec 16) :
    subHalfword p a b = (a.setWidth p.d - b.setWidth p.d).setWidth 16 := by
  have hm : 2^p.d-1 < 2^32 := by
    obtain ⟨l,v,g⟩ := p
    cases l <;> simp only [Profile.d] <;> decide
  apply BitVec.eq_of_toNat_eq
  simp only [subHalfword, BitVec.toNat_setWidth, BitVec.toNat_and, BitVec.toNat_sub,
    BitVec.toNat_ofNat, Nat.mod_eq_of_lt hm, Nat.and_two_pow_sub_one_eq_mod]
  have ha := a.isLt
  have hb := b.isLt
  obtain ⟨l,v,g⟩ := p
  cases l <;> simp only [Profile.d, Nat.reducePow] at * <;> omega

/-- Decode by assembling eight rounded, masked C halfwords at a time and
reading the requested little-endian byte from that row accumulator. -/
def rawKeyDecode (p : Profile) (data : List UInt8) : Bytes p.secBytes :=
  Vector.ofFn fun i => UInt8.ofBitVec (LinkedMatrix.decodedOctet p (physicalWords 8 8 data) i)

theorem rawKeyDecode_eq (p : Profile) (data : List UInt8) :
    rawKeyDecode p data = decode p (DotProduct.narrow p.d (physicalWords 8 8 data)) := by
  apply Vector.ext
  intro i hi
  simp only [rawKeyDecode, Vector.getElem_ofFn, LinkedMatrix.decoded_octet_eq, UInt8.ofBitVec_toBitVec]
  rfl

end Frodo.KEM.Caller.Heap

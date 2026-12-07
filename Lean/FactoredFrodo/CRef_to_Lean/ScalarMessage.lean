import CRef_to_Lean.ScalarMessageCore
import CRef_to_Lean.LinkedMatrixRaw

namespace Frodo.KEM.Caller.Heap

def rawKeyEncode (p : Profile) (data : List UInt8) : Bytes 128 :=
  words128 (messageWord16 p (inputMessage p data))

def rawWordAdd (p : Profile) (a b : List UInt8) : Bytes 128 :=
  words128 fun r c => addHalfword p (physicalWords 8 8 a r c) (physicalWords 8 8 b r c)

def rawWordSub (p : Profile) (a b : List UInt8) : Bytes 128 :=
  words128 fun r c => subHalfword p (physicalWords 8 8 a r c) (physicalWords 8 8 b r c)

/-- Dispatch on the actual raw caller arguments. Each routine reads its
initial bytes before forming its destination, allowing the C in-place aliases. -/
def messageDispatch {σ : Type} (p : Profile) (rest : HelperStep σ) : HelperStep σ :=
  fun s op args size => match op, args, size with
  | "frodo_key_encode", [.bytes data], 128 => (s,rawKeyEncode p data)
  | "frodo_key_decode", [.bytes data], n =>
    if h : p.secBytes = n then (s,h ▸ rawKeyDecode p data) else rest s op args n
  | "frodo_add", [.bytes a,.bytes b], 128 => (s,rawWordAdd p a b)
  | "frodo_sub", [.bytes a,.bytes b], 128 => (s,rawWordSub p a b)
  | other, actual, n => rest s other actual n

theorem message_encode_call {σ} (p : Profile) (rest : HelperStep σ) (s : σ) (data : List UInt8) :
    (messageDispatch p rest s "frodo_key_encode" [.bytes data] 128).2 = rawKeyEncode p data := rfl

theorem message_decode_call {σ} (p : Profile) (rest : HelperStep σ) (s : σ) (data : List UInt8) :
    (messageDispatch p rest s "frodo_key_decode" [.bytes data] p.secBytes).2 = rawKeyDecode p data := by
  simp [messageDispatch]

theorem message_add_call {σ} (p : Profile) (rest : HelperStep σ) (s : σ) (a b : List UInt8) :
    (messageDispatch p rest s "frodo_add" [.bytes a,.bytes b] 128).2 = rawWordAdd p a b := rfl

theorem message_sub_call {σ} (p : Profile) (rest : HelperStep σ) (s : σ) (a b : List UInt8) :
    (messageDispatch p rest s "frodo_sub" [.bytes a,.bytes b] 128).2 = rawWordSub p a b := rfl

theorem rawKeyEncode_canonical (p : Profile) (msg : Bytes p.secBytes) :
    matrixBytes (octets (rawKeyEncode p (octets msg))) (widenWords (encode p msg)) := by
  unfold rawKeyEncode
  rw [inputMessage_octets]
  have h : messageWord16 p msg = widenWords (encode p msg) := funext fun i =>
    funext fun j => messageWord16_eq p msg i j
  rw [h]
  exact words128_rep _

theorem rawKeyEncode_rep (p : Profile) (msg : Bytes p.secBytes) :
    matrixBytes (octets (rawKeyEncode p (octets msg))) (encode p msg) := by
  simpa only [show widenWords (encode p msg) = LinkedMatrix.widen (encode p msg) from rfl,
    LinkedMatrix.narrow_widen] using matrixBytes_narrow p (rawKeyEncode_canonical p msg)

theorem rawKeyDecode_rep (p : Profile) {data : List UInt8} {m : Matrix p.d 8 8}
    (h : matrixBytes data m) : rawKeyDecode p data = decode p m := by
  rw [rawKeyDecode_eq, physical_represented p h]

theorem rawWordAdd_canonical (p : Profile) {a b : List UInt8} {m n : Matrix p.d 8 8}
    (ha : matrixBytes a m) (hb : matrixBytes b n) :
    matrixBytes (octets (rawWordAdd p a b)) (widenWords (add m n)) := by
  have hm := physical_represented p ha
  have hn := physical_represented p hb
  have eq : (fun r c => addHalfword p (physicalWords 8 8 a r c) (physicalWords 8 8 b r c)) =
      widenWords (add m n) := by
    funext r c
    rw [addHalfword_eq]
    change ((DotProduct.narrow p.d (physicalWords 8 8 a) r c) +
      DotProduct.narrow p.d (physicalWords 8 8 b) r c).setWidth 16 = _
    rw [hm, hn]
    rfl
  rw [rawWordAdd, eq]
  exact words128_rep _

theorem rawWordAdd_rep (p : Profile) {a b : List UInt8} {m n : Matrix p.d 8 8}
    (ha : matrixBytes a m) (hb : matrixBytes b n) :
    matrixBytes (octets (rawWordAdd p a b)) (add m n) := by
  simpa only [show widenWords (add m n) = LinkedMatrix.widen (add m n) from rfl,
    LinkedMatrix.narrow_widen] using matrixBytes_narrow p (rawWordAdd_canonical p ha hb)

theorem rawWordSub_canonical (p : Profile) {a b : List UInt8} {m n : Matrix p.d 8 8}
    (ha : matrixBytes a m) (hb : matrixBytes b n) :
    matrixBytes (octets (rawWordSub p a b)) (widenWords (sub m n)) := by
  have hm := physical_represented p ha
  have hn := physical_represented p hb
  have eq : (fun r c => subHalfword p (physicalWords 8 8 a r c) (physicalWords 8 8 b r c)) =
      widenWords (sub m n) := by
    funext r c
    rw [subHalfword_eq]
    change ((DotProduct.narrow p.d (physicalWords 8 8 a) r c) -
      DotProduct.narrow p.d (physicalWords 8 8 b) r c).setWidth 16 = _
    rw [hm, hn]
    rfl
  rw [rawWordSub, eq]
  exact words128_rep _

theorem rawWordSub_rep (p : Profile) {a b : List UInt8} {m n : Matrix p.d 8 8}
    (ha : matrixBytes a m) (hb : matrixBytes b n) :
    matrixBytes (octets (rawWordSub p a b)) (sub m n) := by
  simpa only [show widenWords (sub m n) = LinkedMatrix.widen (sub m n) from rfl,
    LinkedMatrix.narrow_widen] using matrixBytes_narrow p (rawWordSub_canonical p ha hb)

theorem rawWordSub_wide_input (p : Profile) {a b : List UInt8} {m n : Matrix p.d 8 8}
    (ha : matrixBytes a (widenWords m)) (hb : matrixBytes b n) :
    matrixBytes (octets (rawWordSub p a b)) (sub m n) := by
  apply rawWordSub_rep p _ hb
  simpa only [show widenWords m = LinkedMatrix.widen m from rfl, LinkedMatrix.narrow_widen]
    using matrixBytes_narrow p ha

end Frodo.KEM.Caller.Heap

import Std

/-!
Scalar message encoding from Appendix B of Glabush et al., *FrodoKEM*
(ePrint 2025/1861). The closest-integer convention in §2 breaks ties upward.
A B-bit chunk is interpreted least significant bit first. These definitions
take its integer value as input. Matrix serialization is a separate algorithm.
-/
namespace Frodo.Encoding

def encode (d b k : Nat) : Nat := k * 2 ^ (d - b)

def decode (d b x : Nat) : Nat :=
  ((x + 2 ^ (d - b - 1)) / 2 ^ (d - b)) % 2 ^ b

/-- Add an integer perturbation to one encoded coefficient and choose the
canonical representative modulo q before decoding. -/
def perturb (d b k : Nat) (e : Int) : Nat :=
  ((Int.ofNat (encode d b k) + e) % (2 ^ d : Int)).toNat

/-- The three (D,B) pairs in Table 1. Salt and the choice of Gen do not
change the message encoding. -/
def supported (d b : Nat) : Prop :=
  (d = 15 ∧ b = 2) ∨ (d = 16 ∧ b = 3) ∨ (d = 16 ∧ b = 4)

theorem decode_perturb (d b k : Nat) (e : Int)
    (hdb : supported d b) (hk : k < 2 ^ b)
    (hlo : -(2 ^ (d - b - 1) : Int) ≤ e)
    (hhi : e < (2 ^ (d - b - 1) : Int)) :
    decode d b (perturb d b k e) = k := by
  rcases hdb with ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ <;>
    simp only [decode, perturb, encode, Nat.reduceSub, Nat.reducePow,
      Int.reducePow, Int.natCast_mul, Int.ofNat_eq_coe] at * <;> omega

/-- Exact circular decoding cell, valid for arbitrary integer errors including
multiple wraps. The left endpoint is included and the right is excluded. -/
theorem decode_perturb_iff (d b k : Nat) (e : Int)
    (hdb : supported d b) (hk : k < 2 ^ b) :
    decode d b (perturb d b k e) = k ↔
      (e + 2 ^ (d - b - 1)) % (2 ^ d : Int) < 2 ^ (d - b) := by
  rcases hdb with ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ <;>
    simp only [decode, perturb, encode, Nat.reduceSub, Nat.reducePow,
      Int.reducePow, Int.natCast_mul, Int.ofNat_eq_coe] at * <;> omega

theorem decode_encode (d b k : Nat)
    (hdb : supported d b) (hk : k < 2 ^ b) :
    decode d b (encode d b k) = k := by
  rcases hdb with ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ <;>
    simp only [decode, encode, Nat.reduceSub, Nat.reducePow] at * <;> omega

/-- Construct a finite little-endian word from its numbered bits. -/
def bitsLE : (width : Nat) → (Nat → Bool) → BitVec width
  | 0, _ => 0
  | w + 1, f => bitsLE w (fun j => f (j+1)) ++ BitVec.ofBool (f 0)

theorem bit_bitsLE (f : Nat → Bool) {w j : Nat} (hj : j < w) :
    (bitsLE w f).getLsbD j = f j := by
  induction w generalizing j f with
  | zero => omega
  | succ w ih =>
    cases j with
    | zero =>
      rw [bitsLE, BitVec.getLsbD_append, if_pos (by decide)]
      simp only [BitVec.getLsbD_ofBool, decide_true, Bool.true_and]
    | succ j =>
      simpa only [bitsLE, BitVec.getLsbD_append, if_neg (show ¬ j+1 < 1 by omega),
        Nat.add_one_sub_one] using ih (fun t => f (t+1)) (j := j) (by omega)

/-- Read a coordinate from a finite buffer; internal out-of-range reads
have value zero. The round-trip proofs discharge the bounds on valid indices. -/
private def atD {n w : Nat} (buf : Fin n → BitVec w) (i : Nat) : BitVec w :=
  if h : i < n then buf ⟨i, h⟩ else 0

/-- A row-major message chunk. Its bit j comes from bit (B*i+j)%8 of
byte (B*i+j)/8, including chunks that straddle a byte boundary. -/
def messageWord (b : Nat) (msg : Fin (8*b) → BitVec 8) (i : Fin 64) : BitVec b :=
  bitsLE b fun j =>
    let t := b*i.val+j
    (atD msg (t/8)).getLsbD (t%8)

/-- Serialize 64 decoded B-bit chunks, starting at bit 0 of byte 0. -/
def messageBytes (b : Nat) (words : Fin 64 → BitVec b) (i : Fin (8*b)) : BitVec 8 :=
  bitsLE 8 fun j =>
    let t := 8*i.val+j
    (atD words (t/b)).getLsbD (t%b)

/-- A flattened row-major index is in bounds when both coordinates are in bounds. -/
theorem rowMajorIndex_lt {row col rows cols : Nat} (hr : row < rows) (hc : col < cols) :
    row * cols + col < rows * cols := by
  simpa only [Nat.add_zero] using
    (Nat.mul_add_lt_iff_of_lt (b := rows) hc (Nat.zero_lt_of_lt hc)).2 (Or.inl hr)

/-- Division and remainder recover the coordinates of a row-major index. -/
theorem rowMajorIndex_div_mod {row col cols : Nat} (hc : col < cols) :
    (row * cols + col) / cols = row ∧ (row * cols + col) % cols = col :=
  (Nat.div_mod_unique (Nat.zero_lt_of_lt hc)).2
    ⟨by rw [Nat.mul_comm cols, Nat.add_comm col], hc⟩

private theorem word_byte_index {d b : Nat} (hdb : supported d b)
    (byte : Fin (8*b)) (j : Nat) (hj : j < 8) :
    (8*byte.val + j)/b < 64 ∧ 0 < b := by
  have hb := byte.isLt
  rcases hdb with ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ <;> omega

theorem message_roundtrip {d b : Nat} (hdb : supported d b)
    (msg : Fin (8*b) → BitVec 8) : messageBytes b (messageWord b msg) = msg := by
  funext i
  apply BitVec.eq_of_getLsbD_eq
  intro j hj
  obtain ⟨hc, hb⟩ := word_byte_index hdb i j hj
  simp only [messageBytes, bit_bitsLE _ hj, atD, dif_pos hc, messageWord,
    bit_bitsLE _ (Nat.mod_lt _ hb)]
  have hpos := Nat.div_add_mod (8*i.val+j) b
  simp only [hpos]
  have hbyte : (8*i.val+j)/8 = i.val := by omega
  have hbit : (8*i.val+j)%8 = j := by omega
  simp [hbyte, hbit, i.isLt]

/-- The decoded words uniquely determine all output bytes. This direction
corresponds to a C postcondition that checks each chunk of the output. -/
theorem words_roundtrip {d b : Nat} (hdb : supported d b)
    (words : Fin 64 → BitVec b) : messageWord b (messageBytes b words) = words := by
  funext i
  apply BitVec.eq_of_getLsbD_eq
  intro j hj
  have hi := i.isLt
  have hidx : (b*i.val+j)/8 < 8*b := by
    rcases hdb with ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ <;> omega
  simp only [messageWord, bit_bitsLE _ hj, atD, dif_pos hidx, messageBytes,
    bit_bitsLE _ (Nat.mod_lt _ (by decide : 0 < 8)), Nat.div_add_mod]
  have hword : (b*i.val+j)/b = i.val ∧ (b*i.val+j)%b = j := by
    rw [Nat.mul_comm b i.val]
    exact rowMajorIndex_div_mod hj
  simp [hword.1, hword.2, i.isLt]

/-- Scalar decoding commutes with reduction modulo q. In particular this
permits an arbitrary 16-bit C input in the D=15 profile. -/
theorem decode_mod (d b x : Nat) (hdb : supported d b) :
    decode d b (x % 2 ^ d) = decode d b x := by
  rcases hdb with ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ <;>
    simp only [decode, Nat.reduceSub, Nat.reducePow] <;> omega

/-- Characterize an entire lossless message decode by the 64 scalar decoding
cells, for arbitrary (possibly dependent) integer perturbations. -/
theorem message_decode_iff {d b : Nat} (hdb : supported d b)
    (msg : Fin (8*b) → BitVec 8) (err : Fin 64 → Int) :
    (messageBytes b (fun i => BitVec.ofNat b
       (decode d b (perturb d b (messageWord b msg i).toNat (err i)))) = msg) ↔
    (∀ i, (err i + 2 ^ (d-b-1)) % (2 ^ d : Int) < 2 ^ (d-b)) := by
  let scalar := fun i => decode d b (perturb d b (messageWord b msg i).toNat (err i))
  have hlt (i : Fin 64) : scalar i < 2^b :=
    Nat.mod_lt _ (Nat.two_pow_pos b)
  have hword (i : Fin 64) : BitVec.ofNat b (scalar i) = messageWord b msg i ↔
      (err i + 2 ^ (d-b-1)) % (2 ^ d : Int) < 2 ^ (d-b) := by
    rw [BitVec.toNat_eq, BitVec.toNat_ofNat, Nat.mod_eq_of_lt (hlt i)]
    exact decode_perturb_iff _ _ _ _ hdb (messageWord b msg i).isLt
  constructor
  · intro heq i
    apply (hword i).1
    have e := congrArg (fun f => messageWord b f i) heq
    change messageWord b (messageBytes b (fun i => BitVec.ofNat b (scalar i))) i = _ at e
    rwa [words_roundtrip hdb] at e
  · intro he
    have hwords : (fun i => BitVec.ofNat b (scalar i)) = messageWord b msg :=
      funext fun i => (hword i).2 (he i)
    change messageBytes b (fun i => BitVec.ofNat b (scalar i)) = msg
    rw [hwords, message_roundtrip hdb]

/-- Arithmetic contract of message_symbol in cproof/harness.c. For a flat
bit offset t, the C routine reads byte t/8, divides by 2^(t%8), and masks
with modulus two. The argument i identifies a coefficient in row-major order. -/
def symbolArithmetic (b : Nat) (msg : Fin (8*b) → BitVec 8) (i : Fin 64) : Nat :=
  ((List.range b).map fun j =>
    let t := b*i.val+j
    ((atD msg (t/8)).toNat / 2^(t%8) % 2) * 2^j).sum

private theorem bitValue {n : Nat} (a : BitVec n) (j : Nat) :
    (a.getLsbD j).toNat = a.toNat / 2^j % 2 := by
  change (a.toNat.testBit j).toNat = _
  rw [Nat.testBit, Nat.shiftRight_eq_div_pow, Nat.and_comm, Nat.and_one_is_mod]
  by_cases h : a.toNat / 2^j % 2 = 1
  · simp [h]
  · have hx : a.toNat / 2^j % 2 = 0 := by omega
    simp [hx]

private theorem bitsLE_succ (w : Nat) (f : Nat → Bool) :
    (bitsLE (w+1) f).toNat = (bitsLE w (fun j => f (j+1))).toNat*2 + (f 0).toNat :=
  BitVec.toNat_concat _ _

theorem messageWord_arithmetic {d b : Nat} (hdb : supported d b)
    (msg : Fin (8*b) → BitVec 8) (i : Fin 64) :
    (messageWord b msg i).toNat = symbolArithmetic b msg i := by
  rcases hdb with ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ <;>
    simp [messageWord, bitsLE_succ, symbolArithmetic, List.range_succ, bitValue,
      show ∀ f, (bitsLE 0 f).toNat = 0 from fun _ => rfl] <;> omega

end Frodo.Encoding

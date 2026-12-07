import CRef_to_Lean.DotProduct

/-! Word-fold specifications of the linked reference call sites. The secret
matrix has contiguous columns in mul_bs and contiguous rows in mul_add_sb.
The C code assigns the running sum after every multiply and add. -/

namespace Frodo.LinkedMatrix
open Frodo.KEM Frodo.DotProduct

private theorem width_le (p : Profile) : p.d ≤ 16 := by
  obtain ⟨level, variant, generator⟩ := p
  cases level <;> simp [Profile.d]

/-- Mathematical rendering of the exact mask, add, shift, narrowing cast and
second mask in the ACSL decoder formula. -/
def cRound (d b : Nat) (x : BitVec 16) : Nat :=
  (((((x.toNat &&& (2^d - 1)) + 2^(d-b-1)) >>> (d-b)) % 65536) &&& (2^b-1))

theorem cRound_eq (p : Profile) (x : BitVec 16) :
    cRound p.d p.b x = Frodo.Encoding.decode p.d p.b ((x.setWidth p.d).toNat) := by
  unfold cRound
  simp only [Nat.and_two_pow_sub_one_eq_mod]
  obtain ⟨level, variant, generator⟩ := p
  cases level <;> simp only [Frodo.Encoding.decode, Profile.d, Profile.b,
    Nat.and_two_pow_sub_one_eq_mod, Nat.shiftRight_eq_div_pow, BitVec.toNat_setWidth,
    Nat.reduceSub, Nat.reducePow] <;> omega

/-- The reference encoder consumes one little-endian row by repeated right shifts. -/
def cShift (b x : Nat) : Nat → Nat
  | 0 => x
  | j+1 => cShift b x j >>> b

theorem cShift_eq (b x j : Nat) : cShift b x j = x / 2^(b*j) := by
  induction j with
  | zero => simp [cShift]
  | succ j ih =>
    rw [cShift, Nat.shiftRight_eq_div_pow, ih, Nat.div_div_eq_div_mul,
      Nat.mul_succ, Nat.pow_add]

theorem cEncode_eq (p : Profile) (x j : Nat) :
    ((cShift p.b x j &&& (2^p.b-1)) <<< (p.d-p.b)) % 65536 =
      Frodo.Encoding.encode p.d p.b ((x / 2^(p.b*j)) % 2^p.b) := by
  rw [cShift_eq, Nat.and_two_pow_sub_one_eq_mod, Nat.shiftLeft_eq]
  obtain ⟨level, variant, generator⟩ := p
  cases level <;> simp only [Frodo.Encoding.encode, Profile.b, Profile.d,
    Nat.reduceSub, Nat.reducePow] <;> omega

/-- Assemble fixed-width chunks in increasing order of significance. -/
def mergeChunks (w : Nat) (v : Nat → Nat) : Nat → Nat
  | 0 => 0
  | k+1 => mergeChunks w v k ||| ((v k % 2^w) <<< (w*k))

theorem bit_mergeChunks (w : Nat) (hw : 0 < w) (v : Nat → Nat) (n t : Nat) :
    (mergeChunks w v n).testBit t =
      (decide (t < w*n) && (v (t/w)).testBit (t%w)) := by
  induction n with
  | zero => simp [mergeChunks]
  | succ n ih =>
    simp only [mergeChunks, Nat.testBit_or, ih, Nat.testBit_shiftLeft, Nat.testBit_mod_two_pow]
    by_cases hl : t < w*n
    · have hlt : t < w*(n+1) := by rw [Nat.mul_succ]; omega
      simp [hl, Nat.not_le.mpr hl, hlt]
    · by_cases hh : t < w*(n+1)
      · have hk : t/w = n := by
          apply Nat.le_antisymm
          · apply Nat.le_of_lt_succ
            apply (Nat.div_lt_iff_lt_mul hw).2
            simpa [Nat.mul_comm] using hh
          · apply (Nat.le_div_iff_mul_le hw).2
            simpa [Nat.mul_comm] using Nat.le_of_not_lt hl
        have hm : t%w = t-w*n := by
          have hd := Nat.div_add_mod t w
          rw [hk] at hd
          omega
        have hs : t-w*n < w := by
          rw [← hm]
          exact Nat.mod_lt _ hw
        simp [hl, hh, Nat.le_of_not_lt hl, hk, hm, hs]
      · have hs : ¬t-w*n < w := by rw [Nat.mul_succ] at hh; omega
        simp [hl, hh, hs]

/-- Load a row of two, three, or four bytes, little-endian. -/
def rowWord (p : Profile) (msg : Bytes p.secBytes) (r : Fin 8) : Nat :=
  mergeChunks 8 (fun t => ((msg[r.val*p.b + t]?).getD 0).toNat) p.b

private theorem bits_per_symbol (p : Profile) : p.b = 2 ∨ p.b = 3 ∨ p.b = 4 := by
  obtain ⟨level, variant, generator⟩ := p
  cases level <;> simp [Profile.b]

theorem byte_row_chunk (p : Profile) (msg : Bytes p.secBytes) (r j : Fin 8) :
    BitVec.ofNat p.b (rowWord p msg r >>> (p.b*j.val)) = messageChunk p msg (cellIndex r j) := by
  apply BitVec.eq_of_getLsbD_eq
  intro k hk
  simp only [BitVec.getLsbD_ofNat, hk, decide_true, Bool.true_and, Nat.testBit_shiftRight,
    rowWord, bit_mergeChunks 8 (by decide), messageChunk, Frodo.Encoding.messageWord,
    Frodo.Encoding.bit_bitsLE _ hk, cellIndex]
  let a := p.b*j.val+k
  let ix := p.b*(8*r.val+j.val)+k
  have hR := r.isLt
  have hJ := j.isLt
  have hpos : a < 8*p.b := by
    rcases bits_per_symbol p with h|h|h <;> simp [a,h] at * <;> omega
  have hidx : ix/8 = r.val*p.b + a/8 := by
    rcases bits_per_symbol p with h|h|h <;> simp [a,ix,h] at * <;> omega
  have hrange : ix/8 < 8*p.b := by
    rcases bits_per_symbol p with h|h|h <;> simp [a,ix,h] at * <;> omega
  have hmod : ix%8 = a%8 := by
    rcases bits_per_symbol p with h|h|h <;> simp [a,ix,h] at * <;> omega
  change (decide (a < 8*p.b) && (((msg[r.val*p.b + a/8]?).getD 0).toNat.testBit (a%8))) =
      (if h : ix/8 < 8*p.b then (msg.get ⟨ix/8,h⟩).toBitVec else 0).getLsbD (ix%8)
  rw [dif_pos hrange, hmod, ←hidx]
  have hsec : ix/8 < p.secBytes := hrange
  simp only [decide_eq_true hpos, Bool.true_and, Vector.getElem?_eq_getElem hsec, Option.getD_some]
  rfl

/-- The C row load and shift/mask expression supply the exact encoded coefficient. -/
def encodedWord (p : Profile) (msg : Bytes p.secBytes) (r j : Fin 8) : BitVec p.d :=
  BitVec.ofNat p.d (((cShift p.b (rowWord p msg r) j.val &&& (2^p.b-1)) <<< (p.d-p.b)) % 65536)

theorem encoded_word_eq (p : Profile) (msg : Bytes p.secBytes) (r j : Fin 8) :
    encodedWord p msg r j = encode p msg r j := by
  unfold encodedWord encode
  rw [cEncode_eq, ←byte_row_chunk, BitVec.toNat_ofNat, Nat.shiftRight_eq_div_pow]

/-- Lift the unpacked D-bit coefficients into their C uint16_t slots. -/
def widen {d r c : Nat} (m : Matrix d r c) : Matrix 16 r c :=
  fun i j => (m i j).setWidth 16

theorem narrow_widen (p : Profile) {r c : Nat} (m : Matrix p.d r c) :
    narrow p.d (widen m) = m := by
  funext i j
  unfold narrow widen
  apply BitVec.eq_of_getLsbD_eq
  intro k h
  simp [BitVec.getLsbD_setWidth, h, Nat.lt_of_lt_of_le h (width_le p)]

/-- Pack the eight rounded coefficients in row order, then take one output byte. -/
def decodedOctet (p : Profile) (m : Matrix 16 8 8) (i : Fin p.secBytes) : BitVec 8 :=
  let r := i.val/p.b
  let words := fun c => if h : c < 64 then
    cRound p.d p.b (m (cellRow ⟨c,h⟩) (cellCol ⟨c,h⟩)) else 0
  let joined := mergeChunks p.b (fun j => words (8*r+j)) 8
  BitVec.ofNat 8 (joined >>> (8*(i.val%p.b)))

theorem decoded_octet_eq (p : Profile) (m : Matrix 16 8 8) (i : Fin p.secBytes) :
    decodedOctet p m i = ((decode p (narrow p.d m)).get i).toBitVec := by
  apply BitVec.eq_of_getLsbD_eq
  intro k hk
  have hb : 0 < p.b := by rcases bits_per_symbol p with h|h|h <;> omega
  have hi : i.val < 8*p.b := i.isLt
  let t := 8*(i.val%p.b)+k
  let ix := 8*i.val+k
  have ht : t < p.b*8 := by
    rcases bits_per_symbol p with h|h|h <;> simp [t,h] at * <;> omega
  have hidx : 8*(i.val/p.b)+t/p.b = ix/p.b := by
    rcases bits_per_symbol p with h|h|h <;> simp [t,ix,h] at * <;> omega
  have hi64 : ix/p.b < 64 := by
    rcases bits_per_symbol p with h|h|h <;> simp [ix,h] at * <;> omega
  have hmod : t%p.b = ix%p.b := by
    rcases bits_per_symbol p with h|h|h <;> simp [t,ix,h] at * <;> omega
  simp only [decodedOctet, BitVec.getLsbD_ofNat, hk, decide_true, Bool.true_and,
    Nat.testBit_shiftRight, bit_mergeChunks p.b hb]
  change (decide (t < p.b*8) && (if h : 8*(i.val/p.b)+t/p.b < 64 then
      cRound p.d p.b (m (cellRow ⟨_,h⟩) (cellCol ⟨_,h⟩)) else 0).testBit (t%p.b)) = _
  simp only [hidx, hmod, ht, hi64, dif_pos, decide_true, Bool.true_and, cRound_eq]
  change _ = ((decode p (narrow p.d m))[i.val]).toBitVec.getLsbD k
  simp only [decode, Vector.getElem_ofFn, narrow]
  change _ = (Frodo.Encoding.messageBytes p.b
    (fun c => BitVec.ofNat p.b (Frodo.Encoding.decode p.d p.b
      ((m (cellRow c) (cellCol c)).setWidth p.d).toNat)) i).getLsbD k
  simp only [Frodo.Encoding.messageBytes, Frodo.Encoding.bit_bitsLE _ hk]
  change _ = (if h : ix/p.b < 64 then BitVec.ofNat p.b
    (Frodo.Encoding.decode p.d p.b ((m (cellRow ⟨_,h⟩) (cellCol ⟨_,h⟩)).setWidth p.d).toNat)
    else 0).getLsbD (ix%p.b)
  simp only [dif_pos hi64, BitVec.getLsbD_ofNat, Nat.mod_lt _ hb, decide_true, Bool.true_and]

/-- The raw secret-key layout puts Sᵀ in memory. -/
private theorem secret_columns (p : Profile) (st : Matrix 16 8 p.n) :
    narrow p.d (transpose st) = reduceSecret p st := by
  funext i j
  apply BitVec.eq_of_toNat_eq
  simp [narrow, transpose, reduceSecret]

/-- The linked product, in-place subtraction and message decode. -/
def decryptWords (p : Profile) (bp : Matrix 16 8 p.n)
    (st : Matrix 16 8 p.n) (c : Matrix 16 8 8) : Bytes p.secBytes :=
  decode p fun r j => (c r j).setWidth p.d -
    (wordFold (bp r) (st j) 0).setWidth p.d

theorem decrypt_rows (p : Profile) (bp : Matrix 16 8 p.n)
    (st : Matrix 16 8 p.n) (c : Matrix 16 8 8) :
    decryptWords p bp st c =
      decode p (sub (narrow p.d c) (mul (narrow p.d bp) (reduceSecret p st))) := by
  unfold decryptWords
  congr 1
  funext r j
  have hp := mul_bs (width_le p) bp (transpose st) r j
  rw [secret_columns] at hp
  change (c r j).setWidth p.d - _ = (c r j).setWidth p.d - _
  rw [show (wordFold (bp r) (st j) 0).setWidth p.d = _ from hp]

theorem decrypt_body (p : Profile) (st : Matrix 16 8 p.n) (c : CipherBody p) :
    decryptWords p (widen (unpack p 8 p.n c.c1)) st (widen (unpack p 8 8 c.c2)) =
      decrypt st c := by
  rw [decrypt_rows, narrow_widen, narrow_widen]
  rfl

/-- The identical arithmetic in encryption and re-encryption uses arbitrary
noise words and arbitrary message bytes. E is the initial accumulator. -/
def encryptWords (p : Profile) (sp : Matrix 16 8 p.n)
    (b : Matrix 16 p.n 8) (e : Matrix 16 8 8) (msg : Bytes p.secBytes) : Matrix p.d 8 8 :=
  fun r j => (wordFold (fun k => b k j) (sp r) (e r j)).setWidth p.d + encode p msg r j

theorem encrypt_rows (p : Profile) (sp : Matrix 16 8 p.n)
    (b : Matrix 16 p.n 8) (e : Matrix 16 8 8) (msg : Bytes p.secBytes) :
    encryptWords p sp b e msg =
      add (add (mul (narrow p.d sp) (narrow p.d b)) (narrow p.d e)) (encode p msg) := by
  funext r j
  unfold encryptWords
  rw [mul_add_sb_plus_e (width_le p) sp b e r j]
  rfl

/-- Rendering of the WP decryption postcondition for its selected output byte.
It loads the row of eight rounded differences and shifts out the octet. -/
def decryptPostByte (p : Profile) (bp : Matrix 16 8 p.n) (st : Matrix 16 8 p.n)
    (c : Matrix 16 8 8) (i : Fin p.secBytes) : BitVec 8 :=
  decodedOctet p (widen fun r j => (c r j).setWidth p.d -
    (wordFold (bp r) (st j) 0).setWidth p.d) i

theorem decrypt_post_byte (p : Profile) (st : Matrix 16 8 p.n) (c : CipherBody p)
    (i : Fin p.secBytes) :
    decryptPostByte p (widen (unpack p 8 p.n c.c1)) st (widen (unpack p 8 8 c.c2)) i =
      ((decrypt st c).get i).toBitVec := by
  unfold decryptPostByte
  rw [decoded_octet_eq, narrow_widen]
  change ((decryptWords p _ st _).get i).toBitVec = _
  rw [decrypt_body]

/-- Rendering of the WP encryption and re-encryption word postconditions. -/
theorem encrypt_post_word (p : Profile) (sp : Matrix 16 8 p.n) (b : Matrix 16 p.n 8)
    (e : Matrix 16 8 8) (msg : Bytes p.secBytes) (r j : Fin 8) :
    (wordFold (fun k => b k j) (sp r) (e r j)).setWidth p.d + encodedWord p msg r j =
      add (add (mul (narrow p.d sp) (narrow p.d b)) (narrow p.d e)) (encode p msg) r j := by
  rw [encoded_word_eq]
  exact congrFun (congrFun (encrypt_rows p sp b e msg) r) j

end Frodo.LinkedMatrix

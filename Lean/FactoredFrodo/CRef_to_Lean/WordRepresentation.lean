import CRef_to_Lean.KEM

/-! Link the arithmetic postcondition for an arbitrary loaded S-transpose word
in the C decapsulation loop to the secret matrix used by the Lean KEM. -/
namespace Frodo.KEM

theorem read16_in_bounds {n : Nat} (bs : Bytes n) (w : Nat) (h : 2*w+1 < n) :
    read16 bs w =
      (bs[2*w]'(by omega)).toNat + 256 * (bs[2*w+1]'h).toNat := by
  have hl : 2*w < n := by omega
  change (if hi : 2*w < n then bs[2*w]'hi else 0).toNat +
    256 * (if hi : 2*w+1 < n then bs[2*w+1]'hi else 0).toNat = _
  simp [h, hl]

/-- C first performs the OR/shift in 32 bits and converts the result to a
16-bit unsigned word. -/
def c_load16 (lo hi : UInt8) : BitVec 16 :=
  ((lo.toBitVec.setWidth 32) ||| (hi.toBitVec.setWidth 32 <<< 8)).setWidth 16

theorem c_load16_value (lo hi : UInt8) :
    c_load16 lo hi = BitVec.ofNat 16 (lo.toNat + 256*hi.toNat) := by
  have hlo : lo.toNat < 256 := lo.toNat_lt
  have hhi : hi.toNat < 256 := hi.toNat_lt
  have h32lo : lo.toNat < 2^32 := by omega
  have h32hi : hi.toNat < 2^32 := by omega
  have hshift : hi.toNat * 2^8 < 2^32 := by omega
  have hor : (lo.toNat ||| hi.toNat * 2^8) = lo.toNat + 256*hi.toNat := by
    rw [Nat.or_comm, Nat.mul_comm hi.toNat, ← Nat.two_pow_add_eq_or_of_lt (i := 8) hlo]
    omega
  apply BitVec.eq_of_toNat_eq
  simp only [c_load16, BitVec.toNat_setWidth, BitVec.toNat_or, BitVec.toNat_shiftLeft,
    UInt8.toNat_toBitVec, Nat.shiftLeft_eq, Nat.mod_eq_of_lt h32lo, Nat.mod_eq_of_lt h32hi,
    Nat.mod_eq_of_lt hshift, hor, BitVec.toNat_ofNat]

theorem c_load16_eq_read16 {n : Nat} (bs : Bytes n) (w : Nat) (h : 2*w+1 < n) :
    c_load16 (bs[2*w]'(by omega)) (bs[2*w+1]'h) = BitVec.ofNat 16 (read16 bs w) := by
  rw [read16_in_bounds bs w h, c_load16_value]

/-- Masking a regenerated halfword agrees with taking the residue and
zero-extending it back to the comparison width in each FrodoKEM profile. -/
theorem canonical_word_mask (p : Profile) (w : BitVec 16) :
    (w.setWidth p.d).setWidth 16 = w &&& BitVec.ofNat 16 (2^p.d - 1) := by
  have hd : 2^p.d ≤ 2^16 := by
    obtain ⟨l,v,g⟩ := p
    cases l <;> simp only [Profile.d] <;> decide
  have hm : 2^p.d - 1 < 2^16 := by omega
  have hr : w.toNat % 2^p.d < 2^16 :=
    Nat.lt_of_lt_of_le (Nat.mod_lt _ (Nat.two_pow_pos _)) hd
  apply BitVec.eq_of_toNat_eq
  simp only [BitVec.toNat_setWidth, BitVec.toNat_and, BitVec.toNat_ofNat, Nat.mod_eq_of_lt hm,
    Nat.mod_eq_of_lt hr, Nat.and_two_pow_sub_one_eq_mod]

theorem canonical_word_eq_iff (p : Profile) (x y : BitVec 16) :
    (x &&& BitVec.ofNat 16 (2^p.d-1)) = (y &&& BitVec.ofNat 16 (2^p.d-1)) ↔
    x.setWidth p.d = y.setWidth p.d := by
  have hd : p.d ≤ 16 := by
    obtain ⟨l,v,g⟩ := p
    cases l <;> simp only [Profile.d] <;> decide
  rw [← canonical_word_mask, ← canonical_word_mask]
  constructor
  · intro h
    have e := congrArg (BitVec.setWidth p.d) h
    simpa only [BitVec.setWidth_setWidth_of_le _ hd, BitVec.setWidth_eq] using e
  · exact congrArg (BitVec.setWidth 16)

/-- For every serialized key (including a string no key generator emits), the
two bytes loaded by the source loop give the corresponding entry of Sᵀ. -/
theorem decap_sk_word_at (p : Profile) (sk : Bytes p.skBytes) (row : Fin 8) (col : Fin p.n) :
    let w := row.val * p.n + col.val
    let start := p.secBytes + p.pkBytes
    let low := sk[start + 2*w]?.getD 0
    let high := sk[start + 2*w + 1]?.getD 0
    (parseSecret p sk).st row col = BitVec.ofNat 16 (low.toNat + 256 * high.toNat) := by
  let w := row.val * p.n + col.val
  let start := p.secBytes + p.pkBytes
  let prefixSk := (splitAt (n := start + 2*(8*p.n)) (m := p.secBytes) sk).1
  let raw := (splitAt (n := start) (m := 2*(8*p.n)) prefixSk).2
  have hw : w < 8*p.n := Frodo.Encoding.rowMajorIndex_lt row.isLt col.isLt
  have h1 : 2*w+1 < 2*(8*p.n) := by omega
  have hlen : p.skBytes = start + 2*(8*p.n) + p.secBytes := rfl
  have hlo : start + 2*w < p.skBytes := by omega
  have hhi : start + 2*w+1 < p.skBytes := by omega
  change BitVec.ofNat 16 (read16 raw w) =
    BitVec.ofNat 16 ((sk[start + 2*w]?.getD 0).toNat + 256 * (sk[start + 2*w+1]?.getD 0).toNat)
  rw [read16_in_bounds raw w h1]
  simp only [raw, prefixSk, splitAt, Vector.getElem_ofFn, Vector.getElem?_eq_getElem hlo,
    Vector.getElem?_eq_getElem hhi, Option.getD_some]
  have hoff : start + (2*w+1) = start + 2*w+1 := by omega
  simp only [hoff]
  rfl
/-- The key-generation serializer emits precisely the two bytes in the
mathematical secret-key encoding, at the same public-key-relative offset. -/
theorem keygen_sk_bytes_at (p : Profile) (sk : Secret p) (row : Fin 8) (col : Fin p.n) :
    let bs := secretBytes sk
    let w := row.val * p.n + col.val
    let off := p.secBytes + p.pkBytes + 2*w
    let x := (sk.st row col).toNat
    ((bs[off]?.getD 0).toNat, (bs[off+1]?.getD 0).toNat) = (x % 256, x / 256) := by
  let bs := secretBytes sk
  let off := p.secBytes + p.pkBytes + 2*(row.val * p.n + col.val)
  let lo := bs[off]?.getD 0
  let hi := bs[off+1]?.getD 0
  have hx := decap_sk_word_at p bs row col
  change (parseSecret p (secretBytes sk)).st row col = BitVec.ofNat 16 (lo.toNat + 256*hi.toNat) at hx
  rw [parseSecret_secretBytes] at hx
  have hn := congrArg BitVec.toNat hx
  change (sk.st row col).toNat = (lo.toNat + 256*hi.toNat) % 65536 at hn
  have hlo := lo.toNat_lt
  have hhi := hi.toNat_lt
  change lo.toNat < 256 at hlo
  change hi.toNat < 256 at hhi
  change (lo.toNat, hi.toNat) = (_, _)
  apply Prod.ext <;> dsimp <;> omega

end Frodo.KEM

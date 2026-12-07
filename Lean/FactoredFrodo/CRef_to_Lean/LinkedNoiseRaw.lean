import CRef_to_Lean.LinkedNoise

namespace Frodo.KEM.NoiseC

/-- The 16-bit threshold comparison and signed writeback in noise.c. -/
def cHit (w : BitVec 16) (t : Nat) : BitVec 16 :=
  (BitVec.ofNat 16 t - (w >>> 1)) >>> 15

def cWord (p : Profile) (w : BitVec 16) : BitVec 16 :=
  let m := p.thresholds.foldl (fun a t => a + cHit w t) 0
  let s := w &&& 1
  ((-s) ^^^ m) + s

private theorem hit_bits (w t : BitVec 16) (ht : t < 32768) :
    (t - (w >>> 1)) >>> 15 = if t < (w >>> 1) then 1 else 0 := by
  have hw : w.toNat < 65536 := w.isLt
  have hb : t.toNat < 32768 := ht
  have value : (w >>> 1).toNat = w.toNat / 2 := by
    simp [Nat.shiftRight_eq_div_pow]
  by_cases h : t < (w >>> 1)
  · rw [if_pos h]
    have hx : t.toNat < w.toNat / 2 := by simpa only [BitVec.lt_def, value] using h
    apply BitVec.eq_of_toNat_eq
    rw [BitVec.toNat_ushiftRight, BitVec.toNat_sub_of_lt h, value, Nat.shiftRight_eq_div_pow]
    change (65536 - (w.toNat/2 - t.toNat))/32768 = 1
    omega
  · rw [if_neg h]
    have le : (w >>> 1) ≤ t := Nat.le_of_not_gt h
    have hx : w.toNat / 2 ≤ t.toNat := by simpa only [BitVec.le_def, value] using le
    apply BitVec.eq_of_toNat_eq
    rw [BitVec.toNat_ushiftRight, BitVec.toNat_sub_of_le le, value, Nat.shiftRight_eq_div_pow]
    change (t.toNat-w.toNat/2)/32768 = 0
    omega

private theorem hit_count (w : BitVec 16) (t : Nat) (ht : t < 32768) :
    cHit w t = if t < w.toNat / 2 then 1 else 0 := by
  have ht' : t < 2^16 := by omega
  have h := hit_bits w (BitVec.ofNat 16 t) (by simpa [BitVec.lt_def, Nat.mod_eq_of_lt ht'] using ht)
  simpa [cHit, BitVec.lt_def, Nat.mod_eq_of_lt ht', Nat.shiftRight_eq_div_pow] using h

private theorem fold_count (w : BitVec 16) (ts : List Nat) (a : BitVec 16)
    (ht : ∀ t ∈ ts, t < 32768) :
    ts.foldl (fun b t => b + cHit w t) a =
      a + BitVec.ofNat 16 (ts.countP fun t => decide (t < w.toNat / 2)) := by
  induction ts generalizing a with
  | nil => simp
  | cons t rest ih =>
    simp only [List.foldl_cons, List.countP_cons]
    rw [ih _ (by intro u hu; exact ht u (by simp [hu])), hit_count _ _ (ht t (by simp))]
    by_cases hc : t < w.toNat/2
    · simp [hc, BitVec.ofNat_add, BitVec.add_assoc, BitVec.add_comm]
    · simp [hc]

private theorem sign_bits (w m : BitVec 16) :
    (-(w &&& 1) ^^^ m) + (w &&& 1) = if w &&& 1 = 0 then m else -m := by
  by_cases hz : w &&& 1 = 0
  · rw [if_pos hz, hz]
    simp
  · have val : (w &&& 1).toNat = w.toNat % 2 := by simp
    have one : w &&& 1 = 1 := by
      apply BitVec.eq_of_toNat_eq
      have nonzero : (w &&& 1).toNat ≠ 0 := fun eq => hz (BitVec.eq_of_toNat_eq eq)
      rw [val] at nonzero ⊢
      change w.toNat % 2 = 1
      omega
    rw [if_neg hz,one]
    change ((-(1#16)) ^^^ m) + 1#16 = -m
    rw [show -(1#16) = BitVec.allOnes 16 by decide, BitVec.allOnes_xor, BitVec.neg_eq_not_add]

theorem cWord_correct (p : Profile) (w : BitVec 16) :
    cWord p w = BitVec.ofInt 16 (sample p w) := by
  have ht : ∀ t ∈ p.thresholds, t < 32768 := by
    obtain ⟨l,v,g⟩ := p
    cases l <;> simp [Profile.thresholds] <;> omega
  have hlow : w &&& 1 = 0 ↔ w.toNat % 2 = 0 := by
    constructor
    · intro h
      have hn := congrArg BitVec.toNat h
      simpa using hn
    · intro h
      apply BitVec.eq_of_toNat_eq
      simpa using h
  unfold cWord
  rw [fold_count _ _ _ ht, sign_bits]
  by_cases hz : w.toNat % 2 = 0
  · rw [if_pos (hlow.mpr hz)]
    simp [sample, hz]
  · rw [if_neg (fun hf => hz (hlow.mp hf))]
    simp [sample, hz, BitVec.ofInt_neg]

/-- Return the sampled representation bytes for a subspan starting at a word
offset into an arbitrary byte buffer. Each read uses the promoted C LE16 load. -/
def rawWord (p : Profile) (bs : List UInt8) (w : Nat) : BitVec 16 :=
  cWord p (c_load16 (bs[2*w]?.getD 0) (bs[2*w+1]?.getD 0))

def sampleRaw (p : Profile) (bs : List UInt8) (offset bytes : Nat) : Bytes bytes :=
  Vector.ofFn fun j => UInt8.ofNat
    ((rawWord p bs (offset + j.val/2)).toNat / 256^(j.val%2))

theorem sampleRaw_slice (p : Profile) (bs : List UInt8) (k words : Nat) :
    sampleRaw p ((bs.drop (2*k)).take (2*words)) 0 (2*words) =
      sampleRaw p bs k (2*words) := by
  apply Vector.ext
  intro j hj
  simp only [sampleRaw, Vector.getElem_ofFn, Nat.zero_add, rawWord]
  have h0 : 2*(j/2) < 2*words := by omega
  have h1 : 2*(j/2)+1 < 2*words := by omega
  rw [List.getElem?_take_of_lt h0, List.getElem?_take_of_lt h1]
  simp [List.getElem?_drop, Nat.mul_add, Nat.add_assoc]

private theorem rawWord_spec (p : Profile) {n : Nat} (r : Bytes n) {w : Nat}
    (h : 2*w+1 < n) :
    rawWord p (octets r) w = BitVec.ofInt 16 (sample p (BitVec.ofNat 16 (read16 r w))) := by
  have hl : 2*w < n := by omega
  simp [rawWord, cWord_correct, c_load16_value, read16_in_bounds r w h, octets, h, hl,
    Vector.getElem?_eq_getElem]

private theorem narrow (p : Profile) (z : Int) :
    BitVec.ofNat p.d (BitVec.ofInt 16 z).toNat = BitVec.ofInt p.d z := by
  apply BitVec.eq_of_toNat_eq
  obtain ⟨l,v,g⟩ := p
  cases l <;> simp [Profile.d, BitVec.toNat_ofInt, BitVec.toNat_ofNat] <;> omega

/-- The operational byte output represents the paper's complete signed
sample matrix modulo q for any in-bounds rectangular subspan. -/
theorem sampleRaw_matrix (p : Profile) {n : Nat} (r : Bytes n) (k rows cols : Nat)
    (bound : 2*(k+rows*cols) ≤ n) :
    Caller.matrixBytes (octets (sampleRaw p (octets r) k (2*(rows*cols))))
      (sampleMatrix p r k p.d rows cols) := by
  refine ⟨by simp [octets], ?_⟩
  intro row col
  let w := row.val*cols + col.val
  have hw : w < rows*cols := by
    have h := Nat.mul_le_mul_right cols row.isLt
    have hc := col.isLt
    dsimp [w]
    simp [Nat.add_mul] at h
    omega
  have h0 : 2*w < 2*(rows*cols) := by omega
  have h1 : 2*w+1 < 2*(rows*cols) := by omega
  have h2 : 2*(k+w)+1 < n := by omega
  let x := rawWord p (octets r) (k+w)
  have atByte (i : Nat) (hi : i < 2*(rows*cols)) :
      (octets (sampleRaw p (octets r) k (2*(rows*cols))))[i]?.getD 0 =
        UInt8.ofNat ((rawWord p (octets r) (k+i/2)).toNat / 256^(i%2)) := by
    simp [octets, sampleRaw, Vector.getElem?_eq_getElem, hi]
  change BitVec.ofNat p.d (_ + 256*_) = _
  rw [atByte (2*w) h0, atByte (2*w+1) h1]
  have hn : (2*w)/2 = w := by omega
  have hn' : (2*w+1)/2 = w := by omega
  have hb : (2*w)%2 = 0 := by omega
  have hb' : (2*w+1)%2 = 1 := by omega
  simp only [hn, hn', hb, hb', Nat.pow_zero, Nat.div_one, Nat.pow_one, UInt8.toNat_ofNat]
  change BitVec.ofNat p.d (x.toNat % 256 + 256 * (x.toNat/256 % 256)) = _
  have hx := x.isLt
  have decomp : x.toNat % 256 + 256*(x.toNat/256 % 256) = x.toNat := by
    change x.toNat < 65536 at hx
    omega
  rw [decomp]
  simp only [x, rawWord_spec p r h2, narrow, sampleMatrix, w, Nat.add_assoc]

/-- The same executable raw helper yields all sixteen bits of S-transpose
on the first key-generation segment, including the 640 profiles. -/
theorem sampleRaw_stored (p : Profile) (r : Bytes (4*(p.n*8))) :
    sampleRaw p (octets r) 0 (2*(8*p.n)) =
      Caller.storedST p (sampleMatrix p r 0 16 8 p.n) := by
  apply sampleS_of_linked_words
  intro j
  have hj := j.isLt
  have bound : 2*(j.val/2)+1 < 4*(p.n*8) := by omega
  simp [sampleRaw, sampledSecretWord, rawWord_spec p r bound]

end Frodo.KEM.NoiseC

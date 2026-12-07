import CRef_to_Lean.CallerHeapInline

/-! Byte-object semantics of the bit relocation proved for the original C
loops by `linked-codec/loop_contracts.py` and `packing-c/full.py`. -/
namespace Frodo.KEM.Caller.Heap

/-- Source bit for an active destination bit, numbered from the low end of
each symbol as in the C shift. The stream fills each symbol most significant
bit first. -/
def relocatedBit (inputBit : Nat → Nat → Bool) (I O dst bit : Nat) : Bool :=
  let t := ((dst * O) + ((O - 1) - bit))
  inputBit (t / I) ((I - 1) - (t % I))

/-- C packs the low D bits of each physical little-endian 16-bit input word. -/
def packBuffer (d : Nat) (a : List UInt8) (size : Nat) : Bytes size :=
  Vector.ofFn fun dst => UInt8.ofBitVec (Frodo.Encoding.bitsLE 8 fun bit =>
    relocatedBit (fun i b => (loadWord a i).getLsbD b) d 8 dst.val bit)

/-- C clears the unused high output bits. LE16 storage is performed after
the D significant bits have been relocated from the packed input bytes. -/
def unpackWord (d : Nat) (a : List UInt8) (dst : Nat) : BitVec 16 :=
  (Frodo.Encoding.bitsLE d fun bit => relocatedBit
    (fun i b => (a[i]?.getD 0).toBitVec.getLsbD b) 8 d dst bit).setWidth 16

def unpackBuffer (d : Nat) (a : List UInt8) (size : Nat) : Bytes size :=
  Vector.ofFn fun idx => storePart (unpackWord d a (idx.val / 2)) idx.val

/-- The 15-bit native C proof uses the inverse-coordinate relation. Its
witness denotes exactly the source word and source bit used by this helper. -/
theorem inverse_source_coordinate (I O dst bit src srcBit : Nat) (hI : 0 < I)
    (hs : srcBit < I) (witness : src*I+(I-1-srcBit) = dst*O+(O-1-bit)) :
    (dst*O+(O-1-bit))/I = src ∧ I-1-(dst*O+(O-1-bit))%I = srcBit := by
  have hr : I-1-srcBit < I := by omega
  rw [← witness, Nat.mul_add_mod_self_right, Nat.mod_eq_of_lt hr, Nat.mul_comm src I,
    Nat.mul_add_div hI, Nat.div_eq_of_lt hr]
  omega

/-- All eight bits of each output byte of the executable Pack helper follow
the C checker's source-bit formula, including on 16-bit words above q. -/
theorem packBuffer_bit (a : List UInt8) (d size : Nat) (dst : Fin size) (bit : Fin 8) :
    ((packBuffer d a size).get dst).toBitVec.getLsbD bit.val =
    relocatedBit (fun i b => (loadWord a i).getLsbD b) d 8 dst.val bit.val := by
  change ((packBuffer d a size)[dst.val]'dst.isLt).toBitVec.getLsbD bit.val = _
  simp only [packBuffer, Vector.getElem_ofFn, UInt8.toBitVec_ofBitVec, Frodo.Encoding.bit_bitsLE _ bit.isLt]

/-- All sixteen physical bits of the unpacked word are accounted for. The
native C checker quantifies over the high bit as well as the active D bits. -/
theorem unpackWord_bit (a : List UInt8) (d dst : Nat) (b : Fin 16) :
    (unpackWord d a dst).getLsbD b.val =
      if b.val < d then relocatedBit (fun i j => (a[i]?.getD 0).toBitVec.getLsbD j)
        8 d dst b.val else false := by
  by_cases hb : b.val < d
  · simp only [unpackWord, BitVec.getLsbD_setWidth, b.isLt, decide_true, Bool.true_and,
      if_pos hb, Frodo.Encoding.bit_bitsLE _ hb]
  · simp [unpackWord,BitVec.getLsbD_setWidth,b.isLt,hb,
      BitVec.getLsbD_of_ge _ _ (Nat.le_of_not_gt hb)]

/-- The scalar dispatcher receives the same byte objects and scalar arguments
as the C caller. Correctness applies at the exact input and output shapes
proved for the C loop. -/
def packingStep {σ} (ext : HelperStep σ) : HelperStep σ := fun s name args size =>
  match name, args with
  | "frodo_pack", [.bytes a, .scalar _, .scalar _, .scalar d] => (s, packBuffer d a size)
  | "frodo_unpack", [.bytes a, .scalar _, .scalar _, .scalar d] => (s, unpackBuffer d a size)
  | _, _ => ext s name args size

private theorem width_valid (p : Profile) : 0 < p.d ∧ p.d ≤ 16 := by
  obtain ⟨l, v, g⟩ := p
  cases l <;> simp [Profile.d]

private theorem load_at {p : Profile} {r c : Nat} (a : List UInt8) (m : Matrix p.d r c)
    (repr : matrixBytes a m) (i : Fin r) (j : Fin c) :
    (loadWord a (i.val*c+j.val)).setWidth p.d = m i j := by
  unfold loadWord
  rw [c_load16_value, BitVec.setWidth_ofNat_of_le (width_valid p).2]
  exact repr.2 i j

theorem packingStep_pack {σ : Type} (ext : HelperStep σ) (s : σ) (p : Profile)
    {r c : Nat} (a : List UInt8) (m : Matrix p.d r c)
    (aligned : 8*p.packedBytes r c = r*c*p.d) (repr : matrixBytes a m) :
    octets ((packingStep ext s "frodo_pack"
      [.bytes a, .scalar (r*c), .scalar (p.packedBytes r c), .scalar p.d] (p.packedBytes r c)).2) =
    octets (pack p m) := by
  apply congrArg octets
  change packBuffer p.d a _ = pack p m
  apply Vector.ext
  intro z hz
  apply UInt8.eq_of_toBitVec_eq
  apply BitVec.eq_of_getLsbD_eq
  intro b hb
  let t := z*8 + (7-b)
  let e := t/p.d
  have ht : t < r*c*p.d := by dsimp [t]; omega
  have he : e < r*c := (Nat.div_lt_iff_lt_mul (width_valid p).1).2 ht
  have hc : 0 < c := by cases c <;> simp_all
  have hr : e/c < r := (Nat.div_lt_iff_lt_mul hc).2 he
  have hj : e%c < c := Nat.mod_lt _ hc
  have hi : e/c*c + e%c = e := by rw [Nat.mul_comm, Nat.div_add_mod]
  have bitbound : p.d-1-t%p.d < p.d := by have := Nat.mod_lt t (width_valid p).1; omega
  have hword := load_at a m repr ⟨e/c,hr⟩ ⟨e%c,hj⟩
  change (loadWord a (e/c*c+e%c)).setWidth p.d = _ at hword
  rw [hi] at hword
  simp only [packBuffer, pack, Vector.getElem_ofFn, UInt8.toBitVec_ofBitVec,
    Frodo.Encoding.bit_bitsLE _ hb, relocatedBit]
  rw [Nat.mul_comm 8 z]
  change (loadWord a e).getLsbD (p.d-1-t%p.d) =
    (if h : e/c < r then if g : e%c < c then m ⟨_,h⟩ ⟨_,g⟩ else 0 else 0).getLsbD _
  rw [dif_pos hr, dif_pos hj, ← hword, BitVec.getLsbD_setWidth]
  change _ = (decide ((p.d-1-t%p.d) < p.d) && (loadWord a e).getLsbD (p.d-1-t%p.d))
  simp [bitbound]

private theorem unpack_at (p : Profile) (r c : Nat) (w : Bytes (p.packedBytes r c))
    (i : Fin r) (j : Fin c) :
    unpackWord p.d (octets w) (i.val*c+j.val) = widenWords (unpack p r c w) i j := by
  unfold unpackWord widenWords unpack
  congr 1
  apply congrArg (Frodo.Encoding.bitsLE p.d)
  funext bit
  unfold relocatedBit
  let u := ((i.val*c+j.val)*p.d+(p.d-1-bit))/8
  change ( (octets w)[u]?.getD 0).toBitVec.getLsbD _ =
    (if h : u < p.packedBytes r c then w[u]'h else 0).toBitVec.getLsbD _
  by_cases h : u < p.packedBytes r c
  · simp [h, octets, Vector.getElem?_eq_getElem]
  · simp [h, octets, Vector.getElem?_eq_none (by omega : p.packedBytes r c ≤ u)]

private theorem stored_unpacked {p : Profile} (r c : Nat) (w : Bytes (p.packedBytes r c))
    (i : Fin r) (j : Fin c) :
    let k := i.val*c+j.val
    let out := octets (unpackBuffer p.d (octets w) (2*(r*c)))
    (out[2*k]?.getD 0).toNat + 256*(out[2*k+1]?.getD 0).toNat =
      (unpackWord p.d (octets w) k).toNat := by
  let k := i.val*c+j.val
  have hk : k < r*c := by
    have h := Nat.mul_le_mul_right c i.isLt
    rw [Nat.succ_mul] at h
    have hj := j.isLt
    dsimp [k]; omega
  have lo : 2*k < 2*(r*c) := by omega
  have hi : 2*k+1 < 2*(r*c) := by omega
  let u := unpackWord p.d (octets w) k
  have atByte (idx : Nat) (bound : idx < 2*(r*c)) :
      (octets (unpackBuffer p.d (octets w) (2*(r*c))))[idx]?.getD 0 =
        storePart (unpackWord p.d (octets w) (idx/2)) idx := by
    simp [unpackBuffer,octets,bound,Vector.getElem?_eq_getElem]
  change ((octets (unpackBuffer p.d (octets w) (2*(r*c))))[2*k]?.getD 0).toNat + _ = u.toNat
  rw [atByte _ lo, atByte _ hi]
  have even : (2*k)%2 = 0 := by omega
  have odd : (2*k+1)%2 = 1 := by omega
  have k0 : (2*k)/2 = k := by omega
  have k1 : (2*k+1)/2 = k := by omega
  have bound := u.isLt
  simp only [k0, k1]
  change (storePart u (2*k)).toNat + 256*(storePart u (2*k+1)).toNat = u.toNat
  simp [storePart, even, odd, UInt8.toNat_ofNat]
  omega

theorem packingStep_unpack {σ : Type} (ext : HelperStep σ) (s : σ) (p : Profile)
    (r c : Nat) (w : Bytes (p.packedBytes r c)) :
    matrixBytes (octets ((packingStep ext s "frodo_unpack"
      [.bytes (octets w), .scalar (p.packedBytes r c), .scalar (r*c), .scalar p.d] (2*(r*c))).2))
    (widenWords (unpack p r c w)) := by
  refine ⟨by simp [packingStep,octets], ?_⟩
  intro i j
  change BitVec.ofNat 16 (_ + 256*_) = _
  simp only [packingStep]
  rw [stored_unpacked r c w i j, BitVec.ofNat_toNat, unpack_at, BitVec.setWidth_eq]

theorem packingStep_unpack_reduced {σ : Type} (ext : HelperStep σ) (s : σ) (p : Profile)
    (r c : Nat) (w : Bytes (p.packedBytes r c)) :
    matrixBytes (octets ((packingStep ext s "frodo_unpack"
      [.bytes (octets w), .scalar (p.packedBytes r c), .scalar (r*c), .scalar p.d] (2*(r*c))).2))
    (unpack p r c w) := by
  refine ⟨by simp [packingStep,octets], ?_⟩
  intro i j
  change BitVec.ofNat p.d (_ + 256*_) = _
  simp only [packingStep]
  rw [stored_unpacked r c w i j, unpack_at]
  apply BitVec.eq_of_toNat_eq
  simp only [widenWords, BitVec.toNat_ofNat, BitVec.toNat_setWidth]
  have limit := (unpack p r c w i j).isLt
  have bound : 2^p.d ≤ 2^16 := Nat.pow_le_pow_right (by decide) (width_valid p).2
  rw [Nat.mod_eq_of_lt (Nat.lt_of_lt_of_le limit bound), Nat.mod_eq_of_lt limit]

end Frodo.KEM.Caller.Heap

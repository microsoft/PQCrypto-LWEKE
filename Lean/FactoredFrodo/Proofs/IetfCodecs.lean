import IetfFrodoKEM

/-! Inverses of the IETF wire codecs; equivalence of matrix checking and wire checking. -/

namespace Frodo.Ietf

open Frodo.KEM (Profile)

/-! Parsed views and short names used in the refinement lemmas. These are conveniences over
the operations defined by the byte specification, not an additional byte specification. -/
abbrev EncCoins.msg {p : Profile} (coins : EncCoins p) := coins.u
abbrev sample := Sample
abbrev sampleMatrix (p : Profile) {n : Nat} := @SampleMatrix p n
abbrev gen := Gen
abbrev pack (p : Profile) {r c : Nat} := @Pack p r c
abbrev unpack := Unpack
abbrev encode := Encode
abbrev decode := Decode

def keygen (p : Profile) (h : Primitives) (r : KeyCoins p) : Public p × Secret p :=
  let seedA := h.shake p.xof (octets r.z) 16
  let (b, st) := pkeKeygen p h seedA r.seedSE
  let pk : Public p := ⟨seedA, Pack p b⟩
  (pk, ⟨r.s, pk, st, publicHash h pk⟩)

def encrypt {p : Profile} (h : Primitives) (pk : Public p) (u : Bytes p.secBytes)
    (seedSE : Bytes p.seedSEBytes) : CipherBody p :=
  let (B', C) := encryptMatrices h pk u seedSE
  ⟨Pack p B', Pack p C⟩

def decrypt {p : Profile} (st : Matrix 16 8 p.n) (c : CipherBody p) : Bytes p.secBytes :=
  decode p (sub (unpack p 8 8 c.c2) (mul (unpack p 8 p.n c.c1) (reduceSecret p st)))

def encaps {p : Profile} (h : Primitives) (pk : Public p) (r : EncCoins p) :
    Cipher p × Bytes p.secBytes :=
  let (seedSE, k) := derive p h (publicHash h pk) r.msg r.salt
  let ct : Cipher p := ⟨encrypt h pk r.msg seedSE, r.salt⟩
  (ct, finish h ct k)

def decaps {p : Profile} (h : Primitives) (sk : Secret p) (ct : Cipher p) : Bytes p.secBytes :=
  let u' := decrypt sk.st ct.body
  let (seedSE', k') := derive p h sk.pkh u' ct.salt
  let expected := encryptMatrices h sk.pk u' seedSE'
  let received := (Unpack p 8 p.n ct.body.c1, Unpack p 8 8 ct.body.c2)
  finish h ct (if expected = received then k' else sk.s)

def keygenBytes (p : Profile) (h : Primitives) (r : KeyCoins p) : Bytes p.pkBytes × Bytes p.skBytes :=
  let (pk, sk) := keygen p h r
  (publicBytes pk, secretBytes sk)

def encapsBytes (p : Profile) (h : Primitives) (pk : Bytes p.pkBytes) (r : EncCoins p) :
    Bytes p.ctBytes × Bytes p.secBytes :=
  let (ct, ss) := encaps h (parsePublic p pk) r
  (cipherBytes ct, ss)

def decapsBytes (p : Profile) (h : Primitives) (sk : Bytes p.skBytes) (ct : Bytes p.ctBytes) :
    Bytes p.secBytes := decaps h (parseSecret p sk) (parseCipher p ct)


@[simp] theorem splitAt_append {n m : Nat} (a : Bytes n) (b : Bytes m) :
    splitAt (a.append b) = (a, b) := by
  change splitAt (a ++ b) = (a, b)
  apply Prod.ext <;> apply Vector.ext <;> intro i hi <;> simp [splitAt]

@[simp] theorem append_splitAt {n m : Nat} (x : Bytes (n+m)) :
    (splitAt x).1.append (splitAt x).2 = x := by
  change (splitAt x).1 ++ (splitAt x).2 = x
  simpa only [splitAt, Vector.ofFn_getElem, Fin.val_castLE, Fin.val_natAdd] using
    (Vector.ofFn_add (f := fun i : Fin (n + m) => x[i.val])).symm

@[simp] theorem asMatrix_tabulate {d r c : Nat} (a : Matrix d r c) :
    asMatrix (tabulate a) = a := by
  funext i j
  change ((Vector.ofFn (fun k => Vector.ofFn (a k)))[i.val])[j.val] = _
  simp

private theorem getOfFn {α : Type} {n : Nat} (f : Fin n → α) (i : Fin n) :
    (Vector.ofFn f).get i = f i := Vector.getElem_ofFn i.isLt

/-- Explicit per-entry specification of the SHAKE generator independent
of the representation that caches XOF rows. -/
theorem gen_shake_entry (p : Profile) (h : Primitives) (seed : Bytes 16) (i j : Fin p.n)
    (method : p.generator = .shake) :
    gen p h seed i j = BitVec.ofNat p.d
      (read16 (h.shake .shake128 (le16 i.val ++ octets seed) (2*p.n)) j.val) := by
  simp only [gen, Gen, genTable, method, asMatrix_tabulate, getOfFn]

/-- Explicit per-entry specification of the ECB generator independent
of the representation that caches AES blocks. -/
theorem gen_aes_entry (p : Profile) (h : Primitives) (seed : Bytes 16) (i j : Fin p.n)
    (method : p.generator = .aes) :
    gen p h seed i j = BitVec.ofNat p.d
      (read16 (h.aes128 seed (aesCounter i.val (8*(j.val/8)))) (j.val%8)) := by
  simp only [gen, Gen, genTable, method, asMatrix_tabulate, getOfFn]

/-- Every matrix survives its packed wire representation, including dimensions
whose last packed byte contains padding. -/
theorem unpack_pack (p : Profile) {r c : Nat} (a : Matrix p.d r c) :
    unpack p r c (pack p a) = a := by
  funext i j
  apply BitVec.eq_of_getLsbD_eq
  intro t ht
  let e := i.val*c+j.val
  let u := p.d-1-t
  let pos := e*p.d+u
  have hu : u < p.d := by dsimp [u]; omega
  have he : e < r*c := Frodo.Encoding.rowMajorIndex_lt i.isLt j.isLt
  have hp : pos < r*c*p.d := Frodo.Encoding.rowMajorIndex_lt he hu
  have hbyte : pos/8 < p.packedBytes r c := by unfold Profile.packedBytes; omega
  have h7 : 7-pos%8 < 8 := by omega
  have hb : 8*(pos/8) + (7-(7-pos%8)) = pos := by omega
  have hpos : pos / p.d = e ∧ pos % p.d = u := Frodo.Encoding.rowMajorIndex_div_mod hu
  have hentry : e / c = i.val ∧ e % c = j.val := Frodo.Encoding.rowMajorIndex_div_mod j.isLt
  have ht' : p.d - 1 - u = t := by dsimp [u]; omega
  simp only [unpack, Unpack, Frodo.Encoding.bit_bitsLE _ ht]
  change (byteAt (pack p a) (pos/8)).toBitVec.getLsbD (7-pos%8) = _
  simp only [byteAt, dif_pos hbyte, pack, Pack, Vector.getElem_ofFn, UInt8.toBitVec_ofBitVec,
    Frodo.Encoding.bit_bitsLE _ h7, hb, hpos.1, hpos.2, hentry.1, hentry.2, atRC,
    dif_pos i.isLt, dif_pos j.isLt, ht']

/-- Conversely, if a packed field is byte-aligned, all of its possible bit
patterns, including adversarial ciphertext bytes, are canonical encodings. -/
theorem pack_unpack (p : Profile) {r c : Nat}
    (aligned : 8 * p.packedBytes r c = r*c*p.d) (bs : Bytes (p.packedBytes r c)) :
    pack p (unpack p r c bs) = bs := by
  apply Vector.ext
  intro i hi
  apply UInt8.eq_of_toBitVec_eq
  apply BitVec.eq_of_getLsbD_eq
  intro t ht
  let pos := 8*i + (7-t)
  let e := pos/p.d
  have hpos : pos < r*c*p.d := by dsimp [pos]; omega
  have hd : 0 < p.d := by cases p with | mk l v g => cases l <;> simp [Profile.d]
  have hc : 0 < c := by
    apply Nat.pos_of_ne_zero
    intro hz
    simp [hz] at hpos
  have he : e < r*c := (Nat.div_lt_iff_lt_mul hd).2 hpos
  have hr : e/c < r := (Nat.div_lt_iff_lt_mul hc).2 he
  have hj : e%c < c := Nat.mod_lt _ hc
  have hu : p.d-1-pos%p.d < p.d := by have := Nat.mod_lt pos hd; omega
  have hu' : p.d-1-(p.d-1-pos%p.d) = pos%p.d := by have := Nat.mod_lt pos hd; omega
  have he' : e/c*c+e%c = e := Nat.div_add_mod' e c
  have hp' : e*p.d + pos%p.d = pos := Nat.div_add_mod' pos p.d
  have hb : pos/8 = i := by dsimp [pos]; omega
  have hbit : 7-pos%8 = t := by dsimp [pos]; omega
  simp only [pack, Pack, Vector.getElem_ofFn, UInt8.toBitVec_ofBitVec, Frodo.Encoding.bit_bitsLE _ ht]
  change (atRC (unpack p r c bs) (e/c) (e%c)).getLsbD (p.d-1-pos%p.d) = _
  simp only [atRC, dif_pos hr, dif_pos hj, unpack, Unpack, Frodo.Encoding.bit_bitsLE _ hu,
    he', hu', hp', hb, hbit, byteAt, dif_pos hi]

/-- All three matrix fields serialized by FrodoKEM are byte-aligned. -/
theorem packed_aligned (p : Profile) :
    8*p.packedBytes p.n 8 = p.n*8*p.d ∧
    8*p.packedBytes 8 p.n = 8*p.n*p.d ∧
    8*p.packedBytes 8 8 = 8*8*p.d := by
  obtain ⟨l, v, g⟩ := p
  cases l <;> cases v <;> cases g <;> decide

@[simp] theorem parsePublic_publicBytes {p : Profile} (pk : Public p) :
    parsePublic p (publicBytes pk) = pk := by simp [parsePublic, publicBytes]

@[simp] theorem parseCipher_cipherBytes {p : Profile} (ct : Cipher p) :
    parseCipher p (cipherBytes ct) = ct := by simp [parseCipher, cipherBytes]

@[simp] theorem publicBytes_parsePublic (p : Profile) (pk : Bytes p.pkBytes) :
    publicBytes (parsePublic p pk) = pk := by
  simp only [parsePublic, publicBytes]; exact append_splitAt pk

@[simp] theorem cipherBytes_parseCipher (p : Profile) (ct : Bytes p.ctBytes) :
    cipherBytes (parseCipher p ct) = ct := by
  simp only [parseCipher, cipherBytes]
  change ((splitAt (splitAt ct).1).1.append (splitAt (splitAt ct).1).2).append (splitAt ct).2 = ct
  rw [append_splitAt]
  exact append_splitAt ct

private theorem parseWords_secretWords {p : Profile} (st : Matrix 16 8 p.n) :
    parseWords p (secretWords (p := p) st) = st := by
  funext i j
  let w := i.val * p.n + j.val
  have hw : w < 8*p.n := Frodo.Encoding.rowMajorIndex_lt i.isLt j.isLt
  have hw0 : 2*w < 2*(8*p.n) := by omega
  have hw1 : 2*w+1 < 2*(8*p.n) := by omega
  have hword : w / p.n = i.val ∧ w % p.n = j.val :=
    Frodo.Encoding.rowMajorIndex_div_mod j.isLt
  change BitVec.ofNat 16 (read16 (secretWords (p := p) st) w) = _
  simp only [read16, byteAt, dif_pos hw0, dif_pos hw1, secretWords, Vector.getElem_ofFn,
    show 2*w/2 = w by omega, show (2*w+1)/2 = w by omega,
    show (2*w)%2 = 0 by omega, show (2*w+1)%2 = 1 by omega,
    hword.1, hword.2, atRC, dif_pos i.isLt, dif_pos j.isLt, Nat.pow_zero, Nat.pow_one, Nat.div_one]
  apply BitVec.eq_of_toNat_eq
  change ((st i j).toNat % 256 + 256 * (((st i j).toNat / 256) % 256)) % 65536 = _
  have hh := (st i j).isLt
  change (st i j).toNat < 65536 at hh
  omega

@[simp] theorem parseSecret_secretBytes {p : Profile} (sk : Secret p) :
    parseSecret p (secretBytes sk) = sk := by
  simp [parseSecret, secretBytes, parseWords_secretWords]

private theorem secretWords_parseWords (p : Profile) (raw : Bytes (2*(8*p.n))) :
    secretWords (p:=p) (parseWords p raw) = raw := by
  apply Vector.ext
  intro ix hix
  let w := ix/2
  have hn : 0 < p.n := by cases p with | mk l v g => cases l <;> simp [Profile.n]
  have hw : w < 8*p.n := by dsimp [w]; omega
  have hr : w / p.n < 8 := (Nat.div_lt_iff_lt_mul hn).2 hw
  have hc : w % p.n < p.n := Nat.mod_lt w hn
  have hwidx : w / p.n * p.n + w % p.n = w := Nat.div_add_mod' w p.n
  have hlo : 2*w < 2*(8*p.n) := by omega
  have hhi : 2*w+1 < 2*(8*p.n) := by omega
  let lo := (raw[2*w]'hlo).toNat
  let hi := (raw[2*w+1]'hhi).toNat
  have hLo : lo < 256 := UInt8.toNat_lt _
  have hHi : hi < 256 := UInt8.toNat_lt _
  have hVal : (BitVec.ofNat 16 (read16 raw w)).toNat = lo + 256*hi := by
    change (read16 raw w) % 65536 = _
    simp only [read16,byteAt,dif_pos hlo,dif_pos hhi]
    change (lo+256*hi)%65536 = lo+256*hi
    omega
  simp only [secretWords,Vector.getElem_ofFn]
  change UInt8.ofNat ((atRC (parseWords p raw) (w / p.n) (w % p.n)).toNat / 256^(ix%2)) = _
  simp only [atRC, dif_pos hr, dif_pos hc,parseWords, hwidx,hVal]
  apply UInt8.toNat_inj.mp
  by_cases he : ix%2 = 0
  · have ie : ix=2*w := by dsimp [w]; omega
    simp only [he,Nat.pow_zero,Nat.div_one,UInt8.toNat_ofNat']
    change (lo+256*hi)%256 = (raw[ix]'hix).toNat
    have hiw : (raw[ix]'hix).toNat = lo := by simp [lo,← ie]
    omega
  · have ho : ix%2 = 1 := by omega
    have ie : ix=2*w+1 := by dsimp [w]; omega
    simp only [ho,Nat.pow_one,UInt8.toNat_ofNat']
    change ((lo+256*hi)/256)%256 = (raw[ix]'hix).toNat
    have hiw : (raw[ix]'hix).toNat = hi := by simp [hi,← ie]
    omega

/-- The complete secret-key serialization is lossless on every input string,
even when the key has arbitrary 16-bit stored secret words. -/
@[simp] theorem secretBytes_parseSecret (p : Profile) (sk : Bytes p.skBytes) :
    secretBytes (parseSecret p sk) = sk := by
  simp only [parseSecret, secretBytes, secretWords_parseWords, publicBytes_parsePublic]
  change ((((splitAt (splitAt (splitAt sk).1).1).1.append
      (splitAt (splitAt (splitAt sk).1).1).2).append
      (splitAt (splitAt sk).1).2).append (splitAt sk).2) = sk
  rw [append_splitAt, append_splitAt]
  exact append_splitAt sk

/-- For all profiles, testing equality of the two decoded matrices is equivalent to testing
the two packed byte fields. No assumption that the received ciphertext was produced by Encapsulate. -/
theorem matrixCheck_iff_packed {p : Profile} (expected : Matrix p.d 8 p.n × Matrix p.d 8 8)
    (ct : CipherBody p) :
    expected = (unpack p 8 p.n ct.c1, unpack p 8 8 ct.c2) ↔
      (⟨pack p expected.1, pack p expected.2⟩ : CipherBody p) = ct := by
  rcases ct with ⟨c1, c2⟩
  constructor
  · rintro rfl
    simp [pack_unpack p (packed_aligned p).2.1, pack_unpack p (packed_aligned p).2.2]
  · intro h
    have h1 := congrArg CipherBody.c1 h
    have h2 := congrArg CipherBody.c2 h
    apply Prod.ext
    · simpa [unpack_pack] using (congrArg (unpack p 8 p.n) h1)
    · simpa [unpack_pack] using (congrArg (unpack p 8 8) h2)

theorem decaps_packed {p : Profile} (h : Primitives) (sk : Secret p) (ct : Cipher p) :
    decaps h sk ct =
      let msg := decrypt sk.st ct.body
      let (seedSE, k) := derive p h sk.pkh msg ct.salt
      let expected := encrypt h sk.pk msg seedSE
      finish h ct (if expected = ct.body then k else sk.s) := by
  unfold decaps
  dsimp only
  congr 1
  exact ite_congr (propext (matrixCheck_iff_packed _ ct.body)) (fun _ => rfl) (fun _ => rfl)

end Frodo.Ietf

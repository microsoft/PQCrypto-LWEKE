import Common.Params
import Common.Encoding

/-! Deterministic, byte-level specification of the FrodoKEM family.
Reference: Glabush et al., CiC 2025(3), Algorithms 1–12 and Appendix B;
draft-longa-cfrg-frodokem-03 for byte conventions. Matrices are functions
on finite row/column indices. AES and the two SHAKE functions are explicit
arguments; this module makes no computational hardness or entropy assumptions.
-/

namespace Frodo.KEM

abbrev Bytes (n : Nat) := Vector UInt8 n
abbrev Matrix (d rows cols : Nat) := Fin rows → Fin cols → BitVec d

/-- AES argument order is key, then input block. SHAKE length is in bytes. -/
structure Primitives where
  aes128 : Bytes 16 → Bytes 16 → Bytes 16
  shake : Xof → List UInt8 → (outBytes : Nat) → Bytes outBytes

def octets {n : Nat} (x : Bytes n) : List UInt8 := x.toArray.toList

/-- Length-indexed split has no out-of-range accesses, including empty suffixes. -/
def splitAt {n m : Nat} (x : Bytes (n + m)) : Bytes n × Bytes m :=
  (Vector.ofFn fun i => x[i.val]'(by have := i.isLt; omega),
   Vector.ofFn fun j => x[n+j.val]'(by have := j.isLt; omega))

@[simp] theorem splitAt_append {n m : Nat} (a : Bytes n) (b : Bytes m) :
    splitAt (a.append b) = (a, b) := by
  change splitAt (a ++ b) = (a, b)
  apply Prod.ext <;> apply Vector.ext <;> intro i hi <;> simp [splitAt]

@[simp] theorem append_splitAt {n m : Nat} (x : Bytes (n+m)) :
    (splitAt x).1.append (splitAt x).2 = x := by
  change (splitAt x).1 ++ (splitAt x).2 = x
  simpa only [splitAt, Vector.ofFn_getElem, Fin.val_castLE, Fin.val_natAdd] using
    (Vector.ofFn_add (f := fun i : Fin (n + m) => x[i.val])).symm

def le16 (x : Nat) : List UInt8 := [UInt8.ofNat x, UInt8.ofNat (x / 256)]

private def byteAt {n : Nat} (x : Bytes n) (i : Nat) : UInt8 :=
  if hi : i < n then x[i] else 0

def read16 {n : Nat} (x : Bytes n) (word : Nat) : Nat :=
  (byteAt x (2 * word)).toNat + 256 * (byteAt x (2 * word + 1)).toNat

private def atRC {d r c : Nat} (a : Matrix d r c) (row col : Nat) : BitVec d :=
  if hr : row < r then
    if hc : col < c then a ⟨row, hr⟩ ⟨col, hc⟩ else 0
  else 0

/-- The evaluator materializes matrices between operations. Its use at each
KEM entry point is justified by the equality of the two implementations. -/
private abbrev Table (d rows cols : Nat) := Vector (Vector (BitVec d) cols) rows

private def tabulate {d r c : Nat} (a : Matrix d r c) : Table d r c :=
  Vector.ofFn fun i => Vector.ofFn (a i)

private def asMatrix {d r c : Nat} (data : Table d r c) : Matrix d r c :=
  fun i j => (data.get i).get j

@[simp] private theorem asMatrix_tabulate {d r c : Nat} (a : Matrix d r c) :
    asMatrix (tabulate a) = a := by
  funext i j
  change ((Vector.ofFn (fun k => Vector.ofFn (a k)))[i.val])[j.val] = _
  simp

def cacheMatrix {d r c : Nat} (a : Matrix d r c) : Matrix d r c := asMatrix (tabulate a)

@[simp] theorem cacheMatrix_eq {d r c : Nat} (a : Matrix d r c) : cacheMatrix a = a :=
  asMatrix_tabulate a

def transpose {d r c : Nat} (a : Matrix d r c) : Matrix d c r := fun i j => a j i

def add {d r c : Nat} (a b : Matrix d r c) : Matrix d r c := fun i j => a i j + b i j

def sub {d r c : Nat} (a b : Matrix d r c) : Matrix d r c := fun i j => a i j - b i j

def mul {d r n c : Nat} (a : Matrix d r n) (b : Matrix d n c) : Matrix d r c :=
  fun i j => Fin.foldl n (fun acc k => acc + a i k * b k j) 0

/-- Algorithms 1 and 2. Retain the signed sample for the uncompressed secret key. -/
def sample (p : Profile) (word : BitVec 16) : Int :=
  let mag := p.thresholds.countP (fun t => decide (t < word.toNat / 2))
  if word.toNat % 2 = 0 then (mag : Int) else -(mag : Int)

def sampleMatrix (p : Profile) {n : Nat} (random : Bytes n) (wordOffset d rows cols : Nat) :
    Matrix d rows cols :=
  fun i j => BitVec.ofInt d (sample p (BitVec.ofNat 16 (read16 random (wordOffset + i.val * cols + j.val))))

/-- Algorithm 3 uses the starting *column*, a multiple of 8, in the counter. -/
def aesCounter (row col : Nat) : Bytes 16 :=
  Vector.ofFn fun i => match i.val with
    | 0 => UInt8.ofNat row
    | 1 => UInt8.ofNat (row / 256)
    | 2 => UInt8.ofNat col
    | 3 => UInt8.ofNat (col / 256)
    | _ => 0

private theorem block_index (p : Profile) (j : Fin p.n) : j.val/8 < p.n/8 := by
  have hj := j.isLt
  obtain ⟨l,v,g⟩ := p
  cases l <;> simp only [Profile.n] at hj ⊢ <;> omega

/-- Algorithms 3 and 4. Matrix expansion always uses AES-128 or SHAKE128,
including for the 976 and 1344 profiles that otherwise use SHAKE256. -/
private def genTable (p : Profile) (h : Primitives) (seed : Bytes 16) : Table p.d p.n p.n :=
  match p.generator with
  | .shake =>
    let rows := Vector.ofFn (n := p.n) fun i =>
      h.shake .shake128 (le16 i.val ++ octets seed) (2 * p.n)
    tabulate fun i j => BitVec.ofNat p.d (read16 (rows.get i) j.val)
  | .aes =>
    let blocks := Vector.ofFn (n := p.n) fun i =>
      Vector.ofFn (n := p.n / 8) fun j => h.aes128 seed (aesCounter i.val (8 * j.val))
    tabulate fun i j =>
      let block := (blocks.get i).get ⟨j.val / 8, block_index p j⟩
      BitVec.ofNat p.d (read16 block (j.val % 8))

def gen (p : Profile) (h : Primitives) (seed : Bytes 16) : Matrix p.d p.n p.n :=
  asMatrix (genTable p h seed)

private theorem getOfFn {α : Type} {n : Nat} (f : Fin n → α) (i : Fin n) :
    (Vector.ofFn f).get i = f i := Vector.getElem_ofFn i.isLt

/-- Explicit per-entry specification of the SHAKE generator independent
of the representation that caches XOF rows. -/
theorem gen_shake_entry (p : Profile) (h : Primitives) (seed : Bytes 16) (i j : Fin p.n)
    (method : p.generator = .shake) :
    gen p h seed i j = BitVec.ofNat p.d
      (read16 (h.shake .shake128 (le16 i.val ++ octets seed) (2*p.n)) j.val) := by
  simp only [gen, genTable, method, asMatrix_tabulate, getOfFn]

/-- Explicit per-entry specification of the ECB generator independent
of the representation that caches AES blocks. -/
theorem gen_aes_entry (p : Profile) (h : Primitives) (seed : Bytes 16) (i j : Fin p.n)
    (method : p.generator = .aes) :
    gen p h seed i j = BitVec.ofNat p.d
      (read16 (h.aes128 seed (aesCounter i.val (8*(j.val/8)))) (j.val%8)) := by
  simp only [gen, genTable, method, asMatrix_tabulate, getOfFn]

private def tableMul {d r n c : Nat} (a : Table d r n) (b : Table d n c) : Table d r c :=
  tabulate (mul (asMatrix a) (asMatrix b))

/-- Algorithm 11. The first bit in the stream is the most significant bit
of the first coefficient and occupies the high bit of the first byte. -/
def pack (p : Profile) {r c : Nat} (a : Matrix p.d r c) : Bytes (p.packedBytes r c) :=
  Vector.ofFn fun byteIdx => UInt8.ofBitVec (Frodo.Encoding.bitsLE 8 fun t =>
    let pos := 8 * byteIdx.val + (7 - t)
    let entry := pos / p.d
    (atRC a (entry / c) (entry % c)).getLsbD (p.d - 1 - pos % p.d))

/-- Algorithm 12. -/
def unpack (p : Profile) (r c : Nat) (bs : Bytes (p.packedBytes r c)) : Matrix p.d r c :=
  fun i j => Frodo.Encoding.bitsLE p.d fun t =>
    let pos := (i.val * c + j.val) * p.d + (p.d - 1 - t)
    (byteAt bs (pos / 8)).toBitVec.getLsbD (7 - pos % 8)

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
  simp only [unpack, cacheMatrix_eq, Frodo.Encoding.bit_bitsLE _ ht]
  change (byteAt (pack p a) (pos/8)).toBitVec.getLsbD (7-pos%8) = _
  simp only [byteAt, dif_pos hbyte, pack, Vector.getElem_ofFn, UInt8.toBitVec_ofBitVec,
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
  simp only [pack, Vector.getElem_ofFn, UInt8.toBitVec_ofBitVec, Frodo.Encoding.bit_bitsLE _ ht]
  change (atRC (unpack p r c bs) (e/c) (e%c)).getLsbD (p.d-1-pos%p.d) = _
  simp only [atRC, dif_pos hr, dif_pos hj, unpack, cacheMatrix_eq, Frodo.Encoding.bit_bitsLE _ hu,
    he', hu', hp', hb, hbit, byteAt, dif_pos hi]

/-- All three matrix fields serialized by FrodoKEM are byte-aligned. -/
theorem packed_aligned (p : Profile) :
    8*p.packedBytes p.n 8 = p.n*8*p.d ∧
    8*p.packedBytes 8 p.n = 8*p.n*p.d ∧
    8*p.packedBytes 8 8 = 8*8*p.d := by
  obtain ⟨l, v, g⟩ := p
  cases l <;> cases v <;> cases g <;> decide

/-- Appendix B. The message is consumed least-significant bit first in each
byte, and each B-bit group is interpreted little-endian. -/
def cellIndex (i j : Fin 8) : Fin 64 :=
  ⟨8*i.val + j.val, by have := i.isLt; have := j.isLt; omega⟩

def cellRow (c : Fin 64) : Fin 8 := ⟨c.val / 8, by have := c.isLt; omega⟩
def cellCol (c : Fin 64) : Fin 8 := ⟨c.val % 8, Nat.mod_lt _ (by decide)⟩

def messageChunk (p : Profile) (msg : Bytes p.secBytes) (c : Fin 64) : BitVec p.b :=
  Frodo.Encoding.messageWord p.b (fun i => (msg.get i).toBitVec) c

def encode (p : Profile) (msg : Bytes p.secBytes) : Matrix p.d 8 8 :=
  fun i j =>
    BitVec.ofNat p.d (Frodo.Encoding.encode p.d p.b (messageChunk p msg (cellIndex i j)).toNat)

def decode (p : Profile) (m : Matrix p.d 8 8) : Bytes p.secBytes :=
  let words := fun c => BitVec.ofNat p.b
    (Frodo.Encoding.decode p.d p.b (m (cellRow c) (cellCol c)).toNat)
  Vector.ofFn fun i => UInt8.ofBitVec (Frodo.Encoding.messageBytes p.b words i)

structure Public (p : Profile) where
  seedA : Bytes 16
  b : Bytes (p.packedBytes p.n 8)

structure Secret (p : Profile) where
  s : Bytes p.secBytes
  pk : Public p
  /-- Uncompressed signed 16-bit Sᵀ words (two's complement, row-major). -/
  st : Matrix 16 8 p.n
  pkh : Bytes p.secBytes

structure CipherBody (p : Profile) where
  c1 : Bytes (p.packedBytes 8 p.n)
  c2 : Bytes (p.packedBytes 8 8)
  deriving DecidableEq

structure Cipher (p : Profile) where
  body : CipherBody p
  salt : Bytes p.saltBytes

structure KeyCoins (p : Profile) where
  s : Bytes p.secBytes
  seedSE : Bytes p.seedSEBytes
  z : Bytes 16

structure EncCoins (p : Profile) where
  msg : Bytes p.secBytes
  salt : Bytes p.saltBytes

def publicBytes {p : Profile} (pk : Public p) : Bytes p.pkBytes :=
  pk.seedA.append pk.b

def parsePublic (p : Profile) (bs : Bytes p.pkBytes) : Public p :=
  let (seed, b) := splitAt (n := 16) (m := p.packedBytes p.n 8) bs
  ⟨seed, b⟩

def cipherBytes {p : Profile} (ct : Cipher p) : Bytes p.ctBytes :=
  (ct.body.c1.append ct.body.c2).append ct.salt

def parseCipher (p : Profile) (bs : Bytes p.ctBytes) : Cipher p :=
  let (body, salt) := splitAt (n := p.packedBytes 8 p.n + p.packedBytes 8 8) (m := p.saltBytes) bs
  let (c1, c2) := splitAt (n := p.packedBytes 8 p.n) (m := p.packedBytes 8 8) body
  ⟨⟨c1, c2⟩, salt⟩

private def secretWords {p : Profile} (st : Matrix 16 8 p.n) : Bytes (2 * (8 * p.n)) :=
  Vector.ofFn fun i =>
    let word := i.val / 2
    let x := (atRC st (word / p.n) (word % p.n)).toNat
    UInt8.ofNat (x / (256 ^ (i.val % 2)))

def secretBytes {p : Profile} (sk : Secret p) : Bytes p.skBytes :=
  ((sk.s.append (publicBytes sk.pk)).append (secretWords (p := p) sk.st)).append sk.pkh

private def parseWords (p : Profile) (raw : Bytes (2 * (8 * p.n))) : Matrix 16 8 p.n :=
  fun i j => BitVec.ofNat 16 (read16 raw (i.val * p.n + j.val))

def parseSecret (p : Profile) (bs : Bytes p.skBytes) : Secret p :=
  let (prefixSk, pkh) :=
    splitAt (n := p.secBytes + p.pkBytes + 2*(8*p.n)) (m := p.secBytes) bs
  let (headSk, raw) := splitAt (n := p.secBytes + p.pkBytes) (m := 2*(8*p.n)) prefixSk
  let (s, pk) := splitAt (n := p.secBytes) (m := p.pkBytes) headSk
  ⟨s, parsePublic p pk, parseWords p raw, pkh⟩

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

def publicHash (h : Primitives) {p : Profile} (pk : Public p) : Bytes p.secBytes :=
  h.shake p.xof (octets (publicBytes pk)) _

def reduceSecret (p : Profile) (st : Matrix 16 8 p.n) : Matrix p.d p.n 8 :=
  transpose (fun i j => BitVec.ofNat p.d (st i j).toNat)

/-- Algorithm 5 with its seeds supplied explicitly. Return Sᵀ in its
implementation storage representation and B as residues. -/
def pkeKeygen (p : Profile) (h : Primitives) (seedA : Bytes 16) (seedSE : Bytes p.seedSEBytes) :
    Matrix p.d p.n 8 × Matrix 16 8 p.n :=
  let stride := p.n * 8
  let random := h.shake p.xof (0x5F :: octets seedSE) (4 * stride)
  let st := sampleMatrix p random 0 16 8 p.n
  let e := sampleMatrix p random stride p.d p.n 8
  (add (mul (gen p h seedA) (reduceSecret p st)) e, st)

private def pkeKeygenEval (p : Profile) (h : Primitives) (seedA : Bytes 16) (seedSE : Bytes p.seedSEBytes) :
    Matrix p.d p.n 8 × Matrix 16 8 p.n :=
  let stride := p.n * 8
  let random := h.shake p.xof (0x5F :: octets seedSE) (4 * stride)
  let st := tabulate (sampleMatrix p random 0 16 8 p.n)
  let s := tabulate (reduceSecret p (asMatrix st))
  let prod := tableMul (genTable p h seedA) s
  let b := tabulate (add (asMatrix prod) (sampleMatrix p random stride p.d p.n 8))
  (asMatrix b, asMatrix st)

@[csimp] theorem pkeKeygen_eval_eq : pkeKeygen = pkeKeygenEval := by
  funext p h seedA seedSE
  simp only [pkeKeygenEval, pkeKeygen, tableMul, gen, asMatrix_tabulate]

/-- Algorithm 8. The expansion is 2 n n̄ words of 16 bits each. -/
def keygen (p : Profile) (h : Primitives) (r : KeyCoins p) : Public p × Secret p :=
  let seedA := h.shake p.xof (octets r.z) 16
  let (b, st) := pkeKeygen p h seedA r.seedSE
  let pk : Public p := ⟨seedA, pack p b⟩
  (pk, ⟨r.s, pk, st, publicHash h pk⟩)

/-- Algorithm 6 with explicit encryption seed. Return packed C₁ and C₂. -/
def encrypt {p : Profile} (h : Primitives) (pk : Public p) (msg : Bytes p.secBytes)
    (seedSE : Bytes p.seedSEBytes) : CipherBody p :=
  let stride := 8 * p.n
  let random := h.shake p.xof (0x96 :: octets seedSE) (2 * (2 * stride + 64))
  let s' := sampleMatrix p random 0 p.d 8 p.n
  let e' := sampleMatrix p random stride p.d 8 p.n
  let e'' := sampleMatrix p random (2 * stride) p.d 8 8
  let b' := add (mul s' (gen p h pk.seedA)) e'
  let v := add (mul s' (unpack p p.n 8 pk.b)) e''
  ⟨pack p b', pack p (add v (encode p msg))⟩

/-- Algorithm 7 on its packed ciphertext representation. -/
def decrypt {p : Profile} (st : Matrix 16 8 p.n) (c : CipherBody p) : Bytes p.secBytes :=
  decode p (sub (unpack p 8 8 c.c2) (mul (unpack p 8 p.n c.c1) (reduceSecret p st)))

private def encryptEval {p : Profile} (h : Primitives) (pk : Public p) (msg : Bytes p.secBytes)
    (seedSE : Bytes p.seedSEBytes) : CipherBody p :=
  let stride := 8 * p.n
  let random := h.shake p.xof (0x96 :: octets seedSE) (2 * (2*stride + 64))
  let s' := tabulate (sampleMatrix p random 0 p.d 8 p.n)
  let prodA := tableMul s' (genTable p h pk.seedA)
  let prodB := tableMul s' (tabulate (unpack p p.n 8 pk.b))
  let b' := tabulate (add (asMatrix prodA) (sampleMatrix p random stride p.d 8 p.n))
  let v := add (asMatrix prodB) (sampleMatrix p random (2*stride) p.d 8 8)
  let c := tabulate (add v (encode p msg))
  ⟨pack p (asMatrix b'), pack p (asMatrix c)⟩

@[csimp] theorem encrypt_eval_eq : @encrypt = @encryptEval := by
  funext p h pk msg seedSE
  simp only [encryptEval, encrypt, tableMul, gen, asMatrix_tabulate]

private def decryptEval {p : Profile} (st : Matrix 16 8 p.n) (c : CipherBody p) : Bytes p.secBytes :=
  let b' := tabulate (unpack p 8 p.n c.c1)
  let s := tabulate (reduceSecret p st)
  let prod := tableMul b' s
  let m := tabulate (sub (unpack p 8 8 c.c2) (asMatrix prod))
  decode p (asMatrix m)

@[csimp] theorem decrypt_eval_eq : @decrypt = @decryptEval := by
  funext p st c
  simp only [decryptEval, decrypt, tableMul, asMatrix_tabulate]

def derive (p : Profile) (h : Primitives) (pkh msg : Bytes p.secBytes) (salt : Bytes p.saltBytes) :
    Bytes p.seedSEBytes × Bytes p.secBytes :=
  let material := h.shake p.xof (octets pkh ++ octets msg ++ octets salt) (p.seedSEBytes + p.secBytes)
  splitAt material

def finish {p : Profile} (h : Primitives) (c : Cipher p) (k : Bytes p.secBytes) : Bytes p.secBytes :=
  h.shake p.xof (octets (cipherBytes c) ++ octets k) _

/-- Algorithm 9. -/
def encaps {p : Profile} (h : Primitives) (pk : Public p) (r : EncCoins p) :
    Cipher p × Bytes p.secBytes :=
  let (seedSE, k) := derive p h (publicHash h pk) r.msg r.salt
  let ct : Cipher p := ⟨encrypt h pk r.msg seedSE, r.salt⟩
  (ct, finish h ct k)

/-- Algorithm 10. Equality covers both received packed components. All profile
matrix encodings have an integral byte length; every input bit is significant.
The final XOF includes the original received ciphertext, including its salt. -/
def decaps {p : Profile} (h : Primitives) (sk : Secret p) (ct : Cipher p) : Bytes p.secBytes :=
  let msg := decrypt sk.st ct.body
  let (seedSE, k) := derive p h sk.pkh msg ct.salt
  let expected := encrypt h sk.pk msg seedSE
  finish h ct (if expected = ct.body then k else sk.s)

def keygenBytes (p : Profile) (h : Primitives) (r : KeyCoins p) : Bytes p.pkBytes × Bytes p.skBytes :=
  let (pk, sk) := keygen p h r
  (publicBytes pk, secretBytes sk)

def encapsBytes (p : Profile) (h : Primitives) (pk : Bytes p.pkBytes) (r : EncCoins p) :
    Bytes p.ctBytes × Bytes p.secBytes :=
  let (ct, ss) := encaps h (parsePublic p pk) r
  (cipherBytes ct, ss)

def decapsBytes (p : Profile) (h : Primitives) (sk : Bytes p.skBytes) (ct : Bytes p.ctBytes) :
    Bytes p.secBytes := decaps h (parseSecret p sk) (parseCipher p ct)

/-- The deterministic FO agreement implication. PKE recovery is a genuine
hypothesis; FrodoPKE has a nonzero decryption-failure probability. -/
theorem agreement_of_recovery {p : Profile} (h : Primitives) (sk : Secret p) (r : EncCoins p)
    (hashCorrect : sk.pkh = publicHash h sk.pk)
    (recovers : decrypt sk.st (encaps h sk.pk r).1.body = r.msg) :
    decaps h sk (encaps h sk.pk r).1 = (encaps h sk.pk r).2 := by
  simp only [encaps] at recovers
  simp only [decaps, encaps, recovers, hashCorrect, ite_true, if_pos rfl]

/-- The same agreement theorem for serialized keys and ciphertexts. Both key
consistency and the digest relation follow from key generation, for any coins. -/
theorem wire_agreement_of_recovery (p : Profile) (h : Primitives) (kg : KeyCoins p) (r : EncCoins p)
    (recovers : decrypt ((keygen p h kg).2.st) (encaps h (keygen p h kg).1 r).1.body = r.msg) :
    let keys := keygenBytes p h kg
    let out := encapsBytes p h keys.1 r
    decapsBytes p h keys.2 out.1 = out.2 := by
  simp only [keygenBytes, encapsBytes, decapsBytes, parsePublic_publicBytes,
    parseSecret_secretBytes, parseCipher_cipherBytes]
  exact agreement_of_recovery h (keygen p h kg).2 r rfl recovers

theorem implicit_rejection {p : Profile} (h : Primitives) (sk : Secret p) (ct : Cipher p)
    (mismatch :
      let msg := decrypt sk.st ct.body
      encrypt h sk.pk msg (derive p h sk.pkh msg ct.salt).1 ≠ ct.body) :
    decaps h sk ct = finish h ct sk.s := by
  simp only [decaps, if_neg mismatch]

/-- The public byte API's implicit-rejection hash covers the entire received
ciphertext. The fallback seed comes from the received secret key. -/
theorem wire_implicit_rejection (p : Profile) (h : Primitives) (secret : Bytes p.skBytes)
    (received : Bytes p.ctBytes)
    (mismatch :
      let sk := parseSecret p secret
      let ct := parseCipher p received
      let msg := decrypt sk.st ct.body
      encrypt h sk.pk msg (derive p h sk.pkh msg ct.salt).1 ≠ ct.body) :
    decapsBytes p h secret received =
      h.shake p.xof (octets received ++ octets (parseSecret p secret).s) p.secBytes := by
  change decaps h (parseSecret p secret) (parseCipher p received) = _
  rw [implicit_rejection h _ _ mismatch]
  simp only [finish, cipherBytes_parseCipher]

end Frodo.KEM
namespace Frodo.KEM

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

end Frodo.KEM

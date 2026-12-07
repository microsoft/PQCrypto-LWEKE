import Common.Params
import Common.Encoding
import Common.Primitives

/-!
# FrodoKEM, byte specification
Target: Internet-Draft [draft-longa-cfrg-frodokem-03, June 2026](https://datatracker.ietf.org/doc/draft-longa-cfrg-frodokem/03/),
§§5–9. Exposed randomness makes this a deterministic specification for every choice of coins.
`Profile` selects the parameters of §9; `concrete` selects AES-128 and SHAKE as in §§6.7 and 9.1.
Lengths passed to SHAKE below are in *bytes*, while lengths in the draft are in bits.
`Matrix d r c` contains residues modulo 2^d and every serialized argument has its prescribed length.
-/

namespace Frodo.Ietf

open Frodo.KEM (Profile Xof)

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

/-- The concrete FIPS 197 and FIPS 202 primitives used for all twelve parameter sets. -/
def fipsPrimitives : Primitives where
  aes128 := Frodo.Primitives.aes128
  shake
    | .shake128, input, n => Frodo.Primitives.shake128 input.toArray n
    | .shake256, input, n => Frodo.Primitives.shake256 input.toArray n

abbrev concrete := fipsPrimitives

/-! ## Words, matrices and §6 auxiliary functions -/

def le16 (x : Nat) : List UInt8 := [UInt8.ofNat x, UInt8.ofNat (x / 256)]

def byteAt {n : Nat} (x : Bytes n) (i : Nat) : UInt8 :=
  if hi : i < n then x[i] else 0

def read16 {n : Nat} (x : Bytes n) (word : Nat) : Nat :=
  (byteAt x (2 * word)).toNat + 256 * (byteAt x (2 * word + 1)).toNat

def atRC {d r c : Nat} (a : Matrix d r c) (row col : Nat) : BitVec d :=
  if hr : row < r then
    if hc : col < c then a ⟨row, hr⟩ ⟨col, hc⟩ else 0
  else 0

def transpose {d r c : Nat} (a : Matrix d r c) : Matrix d c r := fun i j => a j i

def add {d r c : Nat} (a b : Matrix d r c) : Matrix d r c := fun i j => a i j + b i j

def sub {d r c : Nat} (a b : Matrix d r c) : Matrix d r c := fun i j => a i j - b i j

def mul {d r n c : Nat} (a : Matrix d r n) (b : Matrix d n c) : Matrix d r c :=
  fun i j => Fin.foldl n (fun acc k => acc + a i k * b k j) 0

/-- §6.5. The low bit supplies the sign; count thresholds strictly below the magnitude word. -/
def Sample (p : Profile) (word : BitVec 16) : Int :=
  let mag := p.thresholds.countP (fun t => decide (t < word.toNat / 2))
  if word.toNat % 2 = 0 then (mag : Int) else -(mag : Int)

/-- §6.6. Read row-major 16-bit little-endian samples, starting at the specified word offset. -/
def SampleMatrix (p : Profile) {n : Nat} (random : Bytes n) (wordOffset d rows cols : Nat) :
    Matrix d rows cols :=
  fun i j => BitVec.ofInt d (Sample p (BitVec.ofNat 16 (read16 random (wordOffset + i.val * cols + j.val))))

def aesCounter (row col : Nat) : Bytes 16 :=
  Vector.ofFn fun i => match i.val with
    | 0 => UInt8.ofNat row
    | 1 => UInt8.ofNat (row / 256)
    | 2 => UInt8.ofNat col
    | 3 => UInt8.ofNat (col / 256)
    | _ => 0

theorem block_index (p : Profile) (j : Fin p.n) : j.val/8 < p.n/8 := by
  have hj := j.isLt
  obtain ⟨l,v,g⟩ := p
  cases l <;> simp only [Profile.n] at hj ⊢ <;> omega

abbrev Table (d rows cols : Nat) := Vector (Vector (BitVec d) cols) rows

def tabulate {d r c : Nat} (a : Matrix d r c) : Table d r c :=
  Vector.ofFn fun i => Vector.ofFn (a i)

def asMatrix {d r c : Nat} (data : Table d r c) : Matrix d r c :=
  fun i j => (data.get i).get j

/-- §6.7. Matrix expansion always uses AES-128 or SHAKE128,
including for the 976 and 1344 profiles that otherwise use SHAKE256. -/
def genTable (p : Profile) (h : Primitives) (seed : Bytes 16) : Table p.d p.n p.n :=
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

/-- §6.7. Expand a seed to the entries of the public matrix modulo q. -/
def Gen (p : Profile) (h : Primitives) (seed : Bytes 16) : Matrix p.d p.n p.n :=
  asMatrix (genTable p h seed)

/-- §§6.2 and 6.4: concatenate row-major coefficients, most significant bit first. -/
def Pack (p : Profile) {r c : Nat} (a : Matrix p.d r c) : Bytes (p.packedBytes r c) :=
  Vector.ofFn fun byteIdx => UInt8.ofBitVec (Frodo.Encoding.bitsLE 8 fun t =>
    let pos := 8 * byteIdx.val + (7 - t)
    let entry := pos / p.d
    (atRC a (entry / c) (entry % c)).getLsbD (p.d - 1 - pos % p.d))

def Unpack (p : Profile) (r c : Nat) (bs : Bytes (p.packedBytes r c)) : Matrix p.d r c :=
  fun i j => Frodo.Encoding.bitsLE p.d fun t =>
    let pos := (i.val * c + j.val) * p.d + (p.d - 1 - t)
    (byteAt bs (pos / 8)).toBitVec.getLsbD (7 - pos % 8)

def cellIndex (i j : Fin 8) : Fin 64 :=
  ⟨8*i.val + j.val, by have := i.isLt; have := j.isLt; omega⟩

def cellRow (c : Fin 64) : Fin 8 := ⟨c.val / 8, by have := c.isLt; omega⟩
def cellCol (c : Fin 64) : Fin 8 := ⟨c.val % 8, Nat.mod_lt _ (by decide)⟩

def messageChunk (p : Profile) (msg : Bytes p.secBytes) (c : Fin 64) : BitVec p.b :=
  Frodo.Encoding.messageWord p.b (fun i => (msg.get i).toBitVec) c

/-- §6.3: multiply a B-bit value by q / 2^B. -/
def ec (p : Profile) (val : BitVec p.b) : BitVec p.d :=
  BitVec.ofNat p.d (Frodo.Encoding.encode p.d p.b val.toNat)

/-- §6.3: round to the nearest multiple of q / 2^B (ties up), then reduce modulo 2^B. -/
def dc (p : Profile) (x : BitVec p.d) : BitVec p.b :=
  BitVec.ofNat p.b (Frodo.Encoding.decode p.d p.b x.toNat)

/-- §§6.1 and 6.3: message bits within each byte and each B-bit chunk are least significant first. -/
def Encode (p : Profile) (u : Bytes p.secBytes) : Matrix p.d 8 8 :=
  fun i j => ec p (messageChunk p u (cellIndex i j))

def Decode (p : Profile) (C : Matrix p.d 8 8) : Bytes p.secBytes :=
  let words := fun c => dc p (C (cellRow c) (cellCol c))
  Vector.ofFn fun i => UInt8.ofBitVec (Frodo.Encoding.messageBytes p.b words i)

/-! ## Wire fields (§7) -/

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
  u : Bytes p.secBytes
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

def secretWords {p : Profile} (st : Matrix 16 8 p.n) : Bytes (2 * (8 * p.n)) :=
  Vector.ofFn fun i =>
    let word := i.val / 2
    let x := (atRC st (word / p.n) (word % p.n)).toNat
    UInt8.ofNat (x / (256 ^ (i.val % 2)))

def secretBytes {p : Profile} (sk : Secret p) : Bytes p.skBytes :=
  ((sk.s.append (publicBytes sk.pk)).append (secretWords (p := p) sk.st)).append sk.pkh

def parseWords (p : Profile) (raw : Bytes (2 * (8 * p.n))) : Matrix 16 8 p.n :=
  fun i j => BitVec.ofNat 16 (read16 raw (i.val * p.n + j.val))

def parseSecret (p : Profile) (bs : Bytes p.skBytes) : Secret p :=
  let (prefixSk, pkh) :=
    splitAt (n := p.secBytes + p.pkBytes + 2*(8*p.n)) (m := p.secBytes) bs
  let (headSk, raw) := splitAt (n := p.secBytes + p.pkBytes) (m := 2*(8*p.n)) prefixSk
  let (s, pk) := splitAt (n := p.secBytes) (m := p.pkBytes) headSk
  ⟨s, parsePublic p pk, parseWords p raw, pkh⟩

def publicHash (h : Primitives) {p : Profile} (pk : Public p) : Bytes p.secBytes :=
  h.shake p.xof (octets (publicBytes pk)) _

def reduceSecret (p : Profile) (st : Matrix 16 8 p.n) : Matrix p.d p.n 8 :=
  transpose (fun i j => BitVec.ofNat p.d (st i j).toNat)

/-- §7.1.1: expand the 0x5F stream and construct B and the stored S^T. -/
def pkeKeygen (p : Profile) (h : Primitives) (seedA : Bytes 16) (seedSE : Bytes p.seedSEBytes) :
    Matrix p.d p.n 8 × Matrix 16 8 p.n :=
  let stride := p.n * 8
  let random := h.shake p.xof (0x5F :: octets seedSE) (4 * stride)
  let st := SampleMatrix p random 0 16 8 p.n
  let e := SampleMatrix p random stride p.d p.n 8
  (add (mul (Gen p h seedA) (reduceSecret p st)) e, st)

/-- Shared steps of §§7.2–7.3. The result is the pair (B′, C) during encapsulation
and (B″, C′) during decapsulation, *before* either matrix is packed. -/
def encryptMatrices {p : Profile} (h : Primitives) (pk : Public p) (u : Bytes p.secBytes)
    (seedSE : Bytes p.seedSEBytes) : Matrix p.d 8 p.n × Matrix p.d 8 8 :=
  let stride := 8 * p.n
  let r := h.shake p.xof (0x96 :: octets seedSE) (2 * (2 * stride + 64))
  let S' := SampleMatrix p r 0 p.d 8 p.n
  let E' := SampleMatrix p r stride p.d 8 p.n
  let A := Gen p h pk.seedA
  let B' := add (mul S' A) E'
  let E'' := SampleMatrix p r (2 * stride) p.d 8 8
  let B := Unpack p p.n 8 pk.b
  let V := add (mul S' B) E''
  (B', add V (Encode p u))

def derive (p : Profile) (h : Primitives) (pkh msg : Bytes p.secBytes) (salt : Bytes p.saltBytes) :
    Bytes p.seedSEBytes × Bytes p.secBytes :=
  let material := h.shake p.xof (octets pkh ++ octets msg ++ octets salt) (p.seedSEBytes + p.secBytes)
  splitAt material

def finish {p : Profile} (h : Primitives) (c : Cipher p) (k : Bytes p.secBytes) : Bytes p.secBytes :=
  h.shake p.xof (octets (cipherBytes c) ++ octets k) _

/-- Matrix equality is decidable by checking each pair of finite indices. -/
instance matrixDecidableEq {d rows cols : Nat} : DecidableEq (Matrix d rows cols) :=
  fun a b => decidable_of_iff (∀ i j, a i j = b i j)
    ⟨fun h => funext (fun i => funext (h i)), fun h _ _ => h ▸ rfl⟩

/-! ## The three operations on complete byte strings -/

/-- §7.1.1, KeyGenInternal(s, seedSE, z). S^T uses signed little-endian words
in the secret key, while the public B uses the packed encoding. -/
def KeyGenInternal (p : Profile) (h : Primitives)
    (s : Bytes p.secBytes) (seedSE : Bytes p.seedSEBytes) (z : Bytes 16) :
    Bytes p.pkBytes × Bytes p.skBytes :=
  let seedA := h.shake p.xof (octets z) 16
  let (B, ST) := pkeKeygen p h seedA seedSE
  let pk : Public p := ⟨seedA, Pack p B⟩
  let pkh := publicHash h pk
  (publicBytes pk, secretBytes ⟨s, pk, ST, pkh⟩)

/-- §7.1 with the three random draws supplied explicitly. -/
def KeyGen (p : Profile) (h : Primitives) (r : KeyCoins p) :=
  KeyGenInternal p h r.s r.seedSE r.z

/-- §7.2. The two random draws are u and salt. -/
def Encapsulate (p : Profile) (h : Primitives) (pkBytes : Bytes p.pkBytes) (r : EncCoins p) :
    Bytes p.ctBytes × Bytes p.secBytes :=
  let pk := parsePublic p pkBytes
  let (seedSE, k) := derive p h (publicHash h pk) r.u r.salt
  let (B', C) := encryptMatrices h pk r.u seedSE
  let c : Cipher p := ⟨⟨Pack p B', Pack p C⟩, r.salt⟩
  (cipherBytes c, finish h c k)

/-- §7.3, ciphertext first. B′ and C come from the received ciphertext.
If either differs from the recomputed matrix, select s. Both branches hash
the original ciphertext, including its salt. Accepts arbitrary fixed-size key/ciphertext bytes. -/
def Decapsulate (p : Profile) (h : Primitives) (c : Bytes p.ctBytes) (skBytes : Bytes p.skBytes) :
    Bytes p.secBytes :=
  let ct := parseCipher p c
  let sk := parseSecret p skBytes
  let B' := Unpack p 8 p.n ct.body.c1
  let C := Unpack p 8 8 ct.body.c2
  let M := sub C (mul B' (reduceSecret p sk.st))
  let u' := Decode p M
  let (seedSE', k') := derive p h sk.pkh u' ct.salt
  let expected := encryptMatrices h sk.pk u' seedSE'
  let kHat := if expected = (B', C) then k' else sk.s
  finish h ct kHat

end Frodo.Ietf

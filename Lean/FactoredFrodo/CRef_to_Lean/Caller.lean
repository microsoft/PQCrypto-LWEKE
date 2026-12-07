import CRef_to_Lean.Refinement
import CRef_to_Lean.DecapSelection

/-! Typed interpretation of the public C caller traces. Every `emit` records its
helper arguments as byte spans in addition to computing a value under the
helper's mathematical contract. The trace and the functional projection thus
come from the same program. The dispatcher and SHAKE/matrix helpers are
interpreted at their contracts; this file is not an ISO C memory semantics. -/
namespace Frodo.KEM.Caller
open Refinement Frodo.Selection

/-- Pure contracts at the typed C helper interface. Matrices of width `p.d`
are interpreted modulo q, while the stored transposed secret retains 16 bits.
`sample` takes a word window into the supplying XOF result. -/
@[ext] structure HelperABI (p : Profile) where
  sample : {n : Nat} → Bytes n → (off d r c : Nat) → Matrix d r c
  mulAS : Matrix 16 8 p.n → Matrix p.d p.n 8 → Bytes 16 → Matrix p.d p.n 8
  mulSA : Matrix p.d 8 p.n → Matrix p.d 8 p.n → Bytes 16 → Matrix p.d 8 p.n
  mulSB : Matrix p.d p.n 8 → Matrix p.d 8 p.n → Matrix p.d 8 8 → Matrix p.d 8 8
  mulBS : Matrix p.d 8 p.n → Matrix 16 8 p.n → Matrix p.d 8 8
  pack : {r c : Nat} → Matrix p.d r c → Bytes (p.packedBytes r c)
  unpack : (r c : Nat) → Bytes (p.packedBytes r c) → Matrix p.d r c
  add : Matrix p.d 8 8 → Matrix p.d 8 8 → Matrix p.d 8 8
  sub : Matrix p.d 8 8 → Matrix p.d 8 8 → Matrix p.d 8 8
  encode : Bytes p.secBytes → Matrix p.d 8 8
  decode : Matrix p.d 8 8 → Bytes p.secBytes
  verify : List (BitVec 16 × BitVec 16) → BitVec 8
  select : BitVec 8 → BitVec 8 → BitVec 8 → BitVec 8

def idealABI (p : Profile) (h : Primitives) : HelperABI p where
  sample := sampleMatrix p
  mulAS st e seed := add (mul (gen p h seed) (reduceSecret p st)) e
  mulSA sp ep seed := add (mul sp (gen p h seed)) ep
  mulSB b sp epp := add (mul sp b) epp
  mulBS bp st := mul bp (reduceSecret p st)
  pack := KEM.pack p
  unpack := KEM.unpack p
  add := KEM.add
  sub := KEM.sub
  encode := KEM.encode p
  decode := KEM.decode p
  verify := Selection.verify
  select := Selection.selectByte

structure Span where
  src : String
  off : Nat
  len : Nat
  deriving DecidableEq, Repr

abbrev Wire := List Span
inductive Arg where
  | scalar (n : Nat)
  | data (spans : Wire)
  deriving DecidableEq, Repr
structure Event where
  op : String
  args : List Arg
  bytes : Nat
  deriving DecidableEq, Repr
structure Trace where
  events : List Event
  outputs : List (String × Wire)
  status : Nat
  deriving DecidableEq, Repr

structure Val (α : Type) where
  val : α
  wire : Wire
abbrev Buf (n : Nat) := Val (Bytes n)

def atom (src : String) (off len : Nat) : Wire :=
  if len = 0 then [] else [⟨src, off, len⟩]

/-- A span list represents a concatenation, independent of its segmentation. -/
def spanSlice (off len : Nat) : Wire → Wire
  | [] => []
  | x :: xs =>
    let used := min len (x.len - off)
    atom x.src (x.off + off) used ++ spanSlice (off - x.len) (len - used) xs

def field (v : Val α) (off len : Nat) (f : α → β) : Val β :=
  ⟨f v.val, spanSlice off len v.wire⟩

def input (name : String) (v : Bytes n) : Buf n := ⟨v, atom name 0 n⟩
def bytes (v : Buf n) : Val (List UInt8) := ⟨octets v.val, v.wire⟩
def cat (a b : Val (List UInt8)) : Val (List UInt8) := ⟨a.val ++ b.val, a.wire ++ b.wire⟩
def tag (n : UInt8) : Val (List UInt8) := ⟨[n], atom "#" n.toNat 1⟩

/-- A pure writer for the acyclic helper-call sequence. Its payload and log
can be projected independently without evaluating cryptographic computations. -/
structure Builder (α : Type) where
  value : α
  events : List Event

instance : Monad Builder where
  pure a := ⟨a,[]⟩
  bind x f := ⟨(f x.value).value, x.events ++ (f x.value).events⟩
  map f x := ⟨f x.value,x.events⟩

namespace Builder

def run (b : Builder α) (initial : Nat × List Event) : α × (Nat × List Event) :=
  (b.value, (initial.1+b.events.length, initial.2 ++ b.events))

def run' (b : Builder α) (_ : Nat × List Event) : α := b.value

end Builder

/-- SSA slot assigned at the acyclic caller site. The complete trace certificate
checks each use of a slot against the producing operation's position. An
explicit slot keeps the kernel from repeatedly reducing preceding stateful calls
just to recover the spelling of a register. -/
def emit (slot : Nat) (op : String) (args : List Arg) (size : Nat) (v : α) : Builder (Val α) :=
  ⟨⟨v, atom ("@" ++ toString slot) 0 size⟩,[⟨op,args,size⟩]⟩

def sha (slot : Nat) (p : Profile) (h : Primitives) (x : Val (List UInt8)) (n : Nat) : Builder (Buf n) :=
  emit slot (match p.xof with | .shake128 => "shake128" | .shake256 => "shake256")
    [.data x.wire, .scalar n] n (h.shake p.xof x.val n)

def sampled (slot : Nat) (p : Profile) (ops : HelperABI p) {size : Nat} (r : Buf size) (off d rows cols : Nat) :
    Builder (Val (Matrix d rows cols)) :=
  emit slot "frodo_sample_n" [.data (spanSlice (2*off) (2*(rows*cols)) r.wire), .scalar (rows*cols)]
    (2*(rows*cols)) (ops.sample r.val off d rows cols)

def packM (slot : Nat) (p : Profile) (ops : HelperABI p) {r c : Nat} (v : Val (Matrix p.d r c)) : Builder (Buf (p.packedBytes r c)) :=
  emit slot "frodo_pack" [.data v.wire, .scalar (r*c), .scalar (p.packedBytes r c), .scalar p.d]
    (p.packedBytes r c) (ops.pack v.val)

def unpackM (slot : Nat) (p : Profile) (ops : HelperABI p) (r c : Nat) (v : Buf (p.packedBytes r c)) : Builder (Val (Matrix p.d r c)) :=
  emit slot "frodo_unpack" [.data v.wire, .scalar (p.packedBytes r c), .scalar (r*c), .scalar p.d]
    (2*(r*c)) (ops.unpack r c v.val)

structure PublicFields (p : Profile) where
  seed : Buf 16
  b : Buf (p.packedBytes p.n 8)

def pkFields (p : Profile) (pk : Buf p.pkBytes) : PublicFields p :=
  ⟨field pk 0 16 (fun b => (parsePublic p b).seedA),
   field pk 16 (p.packedBytes p.n 8) (fun b => (parsePublic p b).b)⟩

structure KeysOut (p : Profile) where
  pk : Buf p.pkBytes
  sk : Buf p.skBytes

/-- Keypair success path. The initial randomness spans also determine the
resulting placement of the fallback key inside the serialized secret key. -/
def keyProgram (p : Profile) (h : Primitives) (tape : KeyCoins p)
    (ops : HelperABI p := idealABI p h) : Builder (KeysOut p) := do
  let q := p.secBytes + p.seedSEBytes + 16
  let rng ← emit 0 "randombytes" [.scalar q] q tape
  let s := field rng 0 p.secBytes KeyCoins.s
  let seed := field rng p.secBytes p.seedSEBytes KeyCoins.seedSE
  let z := field rng (p.secBytes+p.seedSEBytes) 16 KeyCoins.z
  let a ← sha 1 p h (bytes z) 16
  let rs ← sha 2 p h (cat (tag 0x5f) (bytes seed)) (4*(p.n*8))
  let st ← sampled 3 p ops rs 0 16 8 p.n
  let e ← sampled 4 p ops rs (p.n*8) p.d p.n 8
  let b ← emit 5 "frodo_mul_add_as_plus_e" [.data st.wire,.data e.wire,.data a.wire] (2*(p.n*8))
    (ops.mulAS st.val e.val a.val)
  let packed ← packM 6 p ops b
  let pk : Public p := ⟨a.val, packed.val⟩
  let raw : Buf p.pkBytes := ⟨publicBytes pk, a.wire ++ packed.wire⟩
  let pkh ← sha 7 p h (bytes raw) p.secBytes
  return ⟨raw, ⟨secretBytes ⟨s.val,pk,st.val,pkh.val⟩, s.wire ++ raw.wire ++ st.wire ++ pkh.wire⟩⟩

def material (slot : Nat) (p : Profile) (h : Primitives) (pkh msg : Buf p.secBytes) (salt : Buf p.saltBytes) :
    Builder (Buf p.seedSEBytes × Buf p.secBytes) := do
  let m ← sha slot p h (cat (cat (bytes pkh) (bytes msg)) (bytes salt)) (p.seedSEBytes+p.secBytes)
  return (field m 0 p.seedSEBytes (fun x => (splitAt (n:=p.seedSEBytes) x).1),
    field m p.seedSEBytes p.secBytes (fun x => (splitAt (n:=p.seedSEBytes) x).2))

structure Recomputed (p : Profile) where
  bp : Val (Matrix p.d 8 p.n)
  c : Val (Matrix p.d 8 8)
  c1 : Option (Buf (p.packedBytes 8 p.n))

/-- The encapsulation caller packs B′ immediately. Decapsulation retains its
word representation. The two callers share the rest of the encryption flow. -/
def regenerate (slot : Nat) (p : Profile) (h : Primitives) (pk : PublicFields p) (msg : Buf p.secBytes)
    (seed : Buf p.seedSEBytes) (packFirst : Bool) (ops : HelperABI p) : Builder (Recomputed p) := do
  let stride := 8*p.n
  let r ← sha slot p h (cat (tag 0x96) (bytes seed)) (2*(2*stride+64))
  let sp ← sampled (slot+1) p ops r 0 p.d 8 p.n
  let ep ← sampled (slot+2) p ops r stride p.d 8 p.n
  let bp ← emit (slot+3) "frodo_mul_add_sa_plus_e" [.data sp.wire,.data ep.wire,.data pk.seed.wire]
    (2*stride) (ops.mulSA sp.val ep.val pk.seed.val)
  let c1 ← if packFirst then some <$> packM (slot+4) p ops bp else pure none
  let tailSlot := if packFirst then slot+5 else slot+4
  let epp ← sampled tailSlot p ops r (2*stride) p.d 8 8
  let b ← unpackM (tailSlot+1) p ops p.n 8 pk.b
  let v ← emit (tailSlot+2) "frodo_mul_add_sb_plus_e" [.data b.wire,.data sp.wire,.data epp.wire] 128
    (ops.mulSB b.val sp.val epp.val)
  let enc ← emit (tailSlot+3) "frodo_key_encode" [.data msg.wire] 128 (ops.encode msg.val)
  let c ← emit (tailSlot+4) "frodo_add" [.data v.wire,.data enc.wire] 128 (ops.add v.val enc.val)
  return ⟨bp,c,c1⟩

structure EncOut (p : Profile) where
  ct : Buf p.ctBytes
  ss : Buf p.secBytes

def encProgram (p : Profile) (h : Primitives) (pk : Buf p.pkBytes) (tape : EncCoins p)
    (ops : HelperABI p := idealABI p h) : Builder (EncOut p) := do
  let pkh ← sha 0 p h (bytes pk) p.secBytes
  let n := p.secBytes+p.saltBytes
  let rng ← emit 1 "randombytes" [.scalar n] n tape
  let msg := field rng 0 p.secBytes EncCoins.msg
  let salt := field rng p.secBytes p.saltBytes EncCoins.salt
  let (seed,k) ← material 2 p h pkh msg salt
  let cc ← regenerate 3 p h (pkFields p pk) msg seed true ops
  let c1 := cc.c1.getD ⟨ops.pack cc.bp.val, []⟩
  let c2 ← packM 13 p ops cc.c
  let ct : Buf p.ctBytes := ⟨(c1.val.append c2.val).append salt.val, c1.wire ++ c2.wire ++ salt.wire⟩
  let ss ← sha 14 p h (cat (bytes ct) (bytes k)) p.secBytes
  return ⟨ct,ss⟩

/-- Compare the unpacked and recomputed matrices exactly as the caller does. -/
def checkM (slot : Nat) {p : Profile} (ops : HelperABI p) {d r c : Nat} (a b : Val (Matrix d r c)) : Builder (Val (BitVec 8)) :=
  emit slot "ct_verify" [.data a.wire,.data b.wire,.scalar (r*c)] 1 (ops.verify (comparisonWords a.val b.val))

def choose (slot : Nat) {p : Profile} (ops : HelperABI p) {n : Nat} (mask : Val (BitVec 8)) (a b : Buf n) : Builder (Buf n) :=
  emit slot "ct_select" [.data a.wire,.data b.wire,.scalar n,.data mask.wire] n
    (Vector.ofFn fun i => UInt8.ofBitVec (ops.select mask.val ((a.val.get i).toBitVec) ((b.val.get i).toBitVec)))

def decProgram (p : Profile) (h : Primitives) (ct : Buf p.ctBytes) (sk : Buf p.skBytes)
    (ops : HelperABI p := idealABI p h) : Builder (Buf p.secBytes) := do
  let c1 := field ct 0 (p.packedBytes 8 p.n) (fun x => (parseCipher p x).body.c1)
  let c2 := field ct (p.packedBytes 8 p.n) (p.packedBytes 8 8) (fun x => (parseCipher p x).body.c2)
  let salt := field ct (p.packedBytes 8 p.n+p.packedBytes 8 8) p.saltBytes (fun x => (parseCipher p x).salt)
  let s := field sk 0 p.secBytes (fun x => (parseSecret p x).s)
  let pk := field sk p.secBytes p.pkBytes (fun x => publicBytes (parseSecret p x).pk)
  let st := field sk (p.secBytes+p.pkBytes) (2*(8*p.n)) (fun x => (parseSecret p x).st)
  let pkh := field sk (p.secBytes+p.pkBytes+2*(8*p.n)) p.secBytes (fun x => (parseSecret p x).pkh)
  let bp ← unpackM 0 p ops 8 p.n c1
  let c ← unpackM 1 p ops 8 8 c2
  let bs ← emit 2 "frodo_mul_bs" [.data bp.wire,.data st.wire] 128 (ops.mulBS bp.val st.val)
  let w ← emit 3 "frodo_sub" [.data c.wire,.data bs.wire] 128 (ops.sub c.val bs.val)
  let msg ← emit 4 "frodo_key_decode" [.data w.wire] p.secBytes (ops.decode w.val)
  let (seed,k) ← material 5 p h pkh msg salt
  let cc ← regenerate 6 p h (pkFields p pk) msg seed false ops
  -- Frodo's low-d comparison invariant interprets this mask as identity on residues.
  let norm ← emit 15 "frodo_reduce_q" [.data cc.bp.wire,.scalar (8*p.n),.scalar p.d] (2*(8*p.n)) cc.bp.val
  let m1 ← checkM 16 ops bp norm
  let m2 ← checkM 17 ops c cc.c
  let mask ← emit 18 "mask_or" [.data m1.wire,.data m2.wire] 1 (m1.val ||| m2.val)
  let selected ← choose 19 ops mask k s
  sha 20 p h (cat (bytes ct) (bytes selected)) p.secBytes

end Frodo.KEM.Caller

import CRef_to_Lean.Caller

namespace Frodo.KEM.Caller
open Refinement Frodo.Selection

/-- Bring concatenations of adjacent byte windows to the emitter's compact form. -/
def joinSpan (x : Span) : Wire → Wire
  | [] => [x]
  | y :: ys =>
    if x.src == y.src && x.src != "#" && x.off+x.len == y.off then
      ⟨x.src,x.off,x.len+y.len⟩ :: ys
    else x :: y :: ys

def normalWire (w : Wire) : Wire := w.foldr joinSpan []
def normalArg : Arg → Arg
  | .data w => .data (normalWire w)
  | .scalar n => .scalar n

def trace {α : Type} (b : Builder α) (outs : α → List (String × Wire)) (status : Nat) : Trace :=
  let (v,(_,es)) := b.run (0,[])
  ⟨es.map (fun e => {e with args := e.args.map normalArg}),
    (outs v).map (fun (name,w) => (name, normalWire w)), status⟩

def keyTrace (p : Profile) (h : Primitives) (k : KeyCoins p) : Trace :=
  trace (keyProgram p h k) (fun v => [("pk",v.pk.wire),("sk",v.sk.wire)]) 0

def encTrace (p : Profile) (h : Primitives) (pk : Bytes p.pkBytes) (e : EncCoins p) : Trace :=
  trace (encProgram p h (input "pk" pk) e) (fun v => [("ct",v.ct.wire),("ss",v.ss.wire)]) 0

def decTrace (p : Profile) (h : Primitives) (ct : Bytes p.ctBytes) (sk : Bytes p.skBytes) : Trace :=
  trace (decProgram p h (input "ct" ct) (input "sk" sk)) (fun v => [("ss",v.wire)]) 0

def failedDraw (slot n : Nat) : Builder (Val Unit) := emit slot "randombytes" [.scalar n] 0 ()
def keyFailTrace (p : Profile) : Trace :=
  trace (failedDraw 0 (p.secBytes + p.seedSEBytes + 16)) (fun _ => []) 1

def encFailTrace (p : Profile) (h : Primitives) (pk : Bytes p.pkBytes) : Trace := trace (do
  let _ ← sha 0 p h (bytes (input "pk" pk)) p.secBytes
  failedDraw 1 (p.secBytes + p.saltBytes)) (fun _ => []) 1

def keyResult (p : Profile) (h : Primitives) (k : KeyCoins p)
    (ops : HelperABI p := idealABI p h) : KeyPair p :=
  let v := (keyProgram p h k ops).run' (0,[])
  (v.pk.val,v.sk.val)

def encResult (p : Profile) (h : Primitives) (pk : Bytes p.pkBytes) (e : EncCoins p)
    (ops : HelperABI p := idealABI p h) : EncResult p :=
  let v := (encProgram p h (input "pk" pk) e ops).run' (0,[])
  (v.ct.val,v.ss.val)

def decResult (p : Profile) (h : Primitives) (ct : Bytes p.ctBytes) (sk : Bytes p.skBytes)
    (ops : HelperABI p := idealABI p h) : Bytes p.secBytes :=
  ((decProgram p h (input "ct" ct) (input "sk" sk) ops).run' (0,[])).val

/-- Projection to the caller's output bytes, independently of tracing. -/
theorem keyResult_eq (p : Profile) (h : Primitives) (k : KeyCoins p) :
    keyResult p h k = keygenBytes p h k := by rfl

private theorem hash_wire (p : Profile) (h : Primitives) (pk : Bytes p.pkBytes) :
    h.shake p.xof (octets pk) p.secBytes = publicHash h (parsePublic p pk) := by
  simp [publicHash]

set_option maxRecDepth 4000 in
set_option maxHeartbeats 800000 in
theorem encResult_eq (p : Profile) (h : Primitives) (pk : Bytes p.pkBytes) (e : EncCoins p) :
    encResult p h pk e = encapsBytes p h pk e := by
  let ct : Cipher p := ⟨encrypt h (parsePublic p pk) e.msg
    (derive p h (h.shake p.xof (octets pk) p.secBytes) e.msg e.salt).1, e.salt⟩
  change (cipherBytes ct, finish h ct (derive p h (h.shake p.xof (octets pk) p.secBytes) e.msg e.salt).2) = _
  simp only [ct, hash_wire, encapsBytes, encaps]

/-- The extracted comparison and branch-free selection yield the same vector
as testing the two packed wire fields for equality, including non-keygen sk. -/
private theorem choose_eq (p : Profile) (ct : CipherBody p) (bp : Matrix p.d 8 p.n)
    (cc : Matrix p.d 8 8) (a b : Bytes p.secBytes) :
    (Vector.ofFn fun i : Fin p.secBytes => UInt8.ofBitVec (selectByte
      (verify (comparisonWords (unpack p 8 p.n ct.c1) bp) |||
       verify (comparisonWords (unpack p 8 8 ct.c2) cc)) ((a.get i).toBitVec) ((b.get i).toBitVec))) =
    (if (⟨pack p bp,pack p cc⟩ : CipherBody p) = ct then a else b) := by
  apply Vector.ext
  intro j hj
  let i : Fin p.secBytes := ⟨j,hj⟩
  have hh := reference_selection p ct bp cc [(a.get i |>.toBitVec,b.get i |>.toBitVec)]
  by_cases he : (⟨pack p bp,pack p cc⟩ : CipherBody p) = ct
  · rw [if_pos he] at hh ⊢
    simp only [selectKey, List.map_cons, List.map_nil, List.cons.injEq, and_true] at hh
    simp only [Vector.getElem_ofFn]; exact congrArg UInt8.ofBitVec hh
  · rw [if_neg he] at hh ⊢
    simp only [selectKey, List.map_cons, List.map_nil, List.cons.injEq, and_true] at hh
    simp only [Vector.getElem_ofFn]; exact congrArg UInt8.ofBitVec hh

private def firstMat (p : Profile) (h : Primitives) (pk : Public p) (seed : Bytes p.seedSEBytes) : Matrix p.d 8 p.n :=
  let stride := 8*p.n
  let r := h.shake p.xof (0x96 :: octets seed) (2*(2*stride+64))
  add (mul (sampleMatrix p r 0 p.d 8 p.n) (gen p h pk.seedA)) (sampleMatrix p r stride p.d 8 p.n)

private def secondMat (p : Profile) (h : Primitives) (pk : Public p) (msg : Bytes p.secBytes) (seed : Bytes p.seedSEBytes) : Matrix p.d 8 8 :=
  let stride := 8*p.n
  let r := h.shake p.xof (0x96 :: octets seed) (2*(2*stride+64))
  add (add (mul (sampleMatrix p r 0 p.d 8 p.n) (unpack p p.n 8 pk.b)) (sampleMatrix p r (2*stride) p.d 8 8)) (encode p msg)

private def selected (p : Profile) (received : CipherBody p) (bp : Matrix p.d 8 p.n)
    (cc : Matrix p.d 8 8) (a b : Bytes p.secBytes) : Bytes p.secBytes :=
  Vector.ofFn fun i => UInt8.ofBitVec (selectByte
    (verify (comparisonWords (unpack p 8 p.n received.c1) bp) |||
     verify (comparisonWords (unpack p 8 8 received.c2) cc)) ((a.get i).toBitVec) ((b.get i).toBitVec))

set_option maxRecDepth 6000 in
set_option maxHeartbeats 1000000 in
theorem decResult_eq (p : Profile) (h : Primitives) (ct : Bytes p.ctBytes) (sk : Bytes p.skBytes) :
    decResult p h ct sk = decapsBytes p h sk ct := by
  let s := parseSecret p sk
  let c := parseCipher p ct
  let msg := decrypt s.st c.body
  let pair := derive p h s.pkh msg c.salt
  let pk := parsePublic p (publicBytes s.pk)
  change h.shake p.xof (octets ct ++ octets (selected p c.body (firstMat p h pk pair.1)
    (secondMat p h pk msg pair.1) pair.2 s.s)) p.secBytes = _
  have hp : pk = s.pk := parsePublic_publicBytes _
  rw [hp, selected, choose_eq]
  change h.shake p.xof (octets ct ++ octets (if encrypt h s.pk msg pair.1 = c.body then pair.2 else s.s)) p.secBytes = _
  simp only [decapsBytes, decaps, finish, cipherBytes_parseCipher, s, c, msg, pair]

/-- Initial caller-owned bytes are explicit so that failed entropy draws can
return the previous buffers. In the combined wrapper the second draw can fail
after the generated keypair has already been written. -/
def returns (code : Int) (v : α) : Behaviors α := fun o => o = .returned code v

def standard (p : Profile) (h : Primitives) (initialK : KeyPair p) (initialE : EncResult p)
    (ops : HelperABI p := idealABI p h) : StandardAPI p where
  keypair
    | .failed => returns 1 initialK
    | .available k => returns 0 (keyResult p h k ops)
  enc pk
    | .failed => returns 1 initialE
    | .available e => returns 0 (encResult p h pk e ops)
  dec sk ct := returns 0 (decResult p h ct sk ops)

def ephemeral (p : Profile) (h : Primitives) (initialK : KeyPair p) (initialE : EncResult p)
    (ops : HelperABI p := idealABI p h) : EphemeralAPI p where
  keypairEnc
    | .failed, _ => returns 1 (initialE, initialK)
    | .available k, .failed => returns 1 (initialE,keyResult p h k ops)
    | .available k, .available e =>
        let keys := keyResult p h k ops
        returns 0 (encResult p h keys.1 e ops, keys)
  dec sk ct := returns 0 (decResult p h ct sk ops)

private theorem fail_reports (v : α) : reportsEntropyFailure (returns 1 v) :=
  ⟨⟨_,rfl⟩,fun _ ho => ⟨v,ho⟩⟩

/-- Full byte and status contract for the standard caller interpreted using the
mathematical helper contracts. The relation carries no unstated success branch. -/
theorem standard_target (l : Level) (g : Generator)
    (initialK : KeyPair ⟨l,.standard,g⟩) (initialE : EncResult ⟨l,.standard,g⟩) :
    standardTarget l g (standard _ fipsPrimitives initialK initialE) := by
  refine ⟨?_,?_,?_,fail_reports _,fun _ => fail_reports _⟩
  · intro k; dsimp [standard, implements, returns]; rw [keyResult_eq]; exact fun _ => Iff.rfl
  · intro pk e; dsimp [standard, implements, returns]; rw [encResult_eq]; exact fun _ => Iff.rfl
  · intro sk ct; dsimp [standard, implements, returns]; rw [decResult_eq]; exact fun _ => Iff.rfl

/-- The ephemeral combined call forwards the generated public key to its second
stage and propagates failure from either entropy request. -/
theorem ephemeral_target (l : Level) (g : Generator)
    (initialK : KeyPair ⟨l,.ephemeral,g⟩) (initialE : EncResult ⟨l,.ephemeral,g⟩) :
    ephemeralTarget l g (ephemeral _ fipsPrimitives initialK initialE) := by
  refine ⟨?_,?_,fun _ => fail_reports _,fun _ => fail_reports _⟩
  · intro k e; dsimp [ephemeral, implements, returns]; rw [keyResult_eq,encResult_eq]; exact fun _ => Iff.rfl
  · intro sk ct; dsimp [ephemeral, implements, returns]; rw [decResult_eq]; exact fun _ => Iff.rfl

end Frodo.KEM.Caller

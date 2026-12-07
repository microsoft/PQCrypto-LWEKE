import CRef_to_Lean.CallerLayout

namespace Frodo.KEM.Caller

/-- Memory representation of the C sampled S-transpose output. Each physical
word is emitted in little-endian order, including signed negative samples. -/
def storedST (p : Profile) (st : Matrix 16 8 p.n) : Bytes (2*(8*p.n)) :=
  Vector.ofFn fun i =>
    let w := i.val/2
    let r := w/p.n
    let c := w%p.n
    let x : BitVec 16 := if hr : r < 8 then if hc : c < p.n then st ⟨r,hr⟩ ⟨c,hc⟩ else 0 else 0
    UInt8.ofNat (x.toNat / (256^(i.val%2)))

theorem sk_serialized (p : Profile) (s : Secret p) : octets (secretBytes s) =
    ((octets s.s ++ octets (publicBytes s.pk)) ++ octets (storedST p s.st)) ++ octets s.pkh := by
  change octets (((s.s.append (publicBytes s.pk)).append (storedST p s.st)).append s.pkh) = _
  simp only [octets_cat]

def resultBytes (lookup : ByteValuation) (i n : Nat) : List UInt8 :=
  wireBytes lookup (atom ("@" ++ toString i) 0 n)

/-- Per-call representation obligations on a raw-byte replay of key generation.
Only individual helper results are constrained. The public key hash is taken
on the bytes produced by the two earlier calls. Public output buffers and the
final secret-key assembly do not occur among these hypotheses. -/
structure KeygenReplies (p : Profile) (h : Primitives) (k : KeyCoins p) (f : ByteValuation) : Prop where
  entropy : resultBytes f 0 (p.secBytes+p.seedSEBytes+16) = octets k.s ++ octets k.seedSE ++ octets k.z
  seed : resultBytes f 1 16 = octets (h.shake p.xof (octets k.z) 16)
  sample : let st := (pkeKeygen p h (h.shake p.xof (octets k.z) 16) k.seedSE).2
           resultBytes f 3 (2*(8*p.n)) = octets (storedST p st)
  pack : let b := (pkeKeygen p h (h.shake p.xof (octets k.z) 16) k.seedSE).1
         resultBytes f 6 (p.packedBytes p.n 8) = octets (KEM.pack p b)
  hash : resultBytes f 7 p.secBytes = octets (h.shake p.xof
    (resultBytes f 1 16 ++ resultBytes f 6 (p.packedBytes p.n 8)) p.secBytes)

private theorem wire_cat (f : ByteValuation) (a b : Wire) :
    wireBytes f (a++b) = wireBytes f a ++ wireBytes f b := List.flatMap_append

/-- Replay the complete extracted keygen caller on raw byte buffers. Local
helper representations imply the serialized public and secret key bytes. -/
theorem keygen_public_replay {σ : Type} (step : HelperStep σ) (initial : ReplayState σ)
    (p : Profile) (h : Primitives) (k : KeyCoins p)
    (localReplies : KeygenReplies p h k (replayEvents step initial (keyTrace p h k).events).lookup) :
    (replayTrace step initial (keyTrace p h k)).outputs =
      [("pk",octets (keygenBytes p h k).1),("sk",octets (keygenBytes p h k).2)] := by
  let f := (replayEvents step initial (keyTrace p h k).events).lookup
  let total := p.secBytes+p.seedSEBytes+16
  let pkWire := atom "@1" 0 16 ++ atom "@6" 0 (p.packedBytes p.n 8)
  let skWire := spanSlice 0 p.secBytes (atom "@0" 0 total) ++ pkWire ++ atom "@3" 0 (2*(8*p.n)) ++ atom "@7" 0 p.secBytes
  change [("pk",wireBytes f (normalWire pkWire)),("sk",wireBytes f (normalWire skWire))] = _
  simp only [normalWire_bytes, skWire, pkWire, wire_cat, spanSlice_bytes, List.drop_zero]
  change [("pk",resultBytes f 1 16 ++ resultBytes f 6 _),
    ("sk",((resultBytes f 0 total).take p.secBytes ++ (resultBytes f 1 16 ++ resultBytes f 6 _)) ++ resultBytes f 3 _ ++ resultBytes f 7 _)] = _
  obtain ⟨rng,sa,samp,pac,hash⟩ := localReplies
  change resultBytes f 0 total = _ at rng
  change resultBytes f 1 16 = _ at sa
  dsimp only at samp pac
  change resultBytes f 3 _ = _ at samp
  change resultBytes f 6 _ = _ at pac
  change resultBytes f 7 _ = _ at hash
  rw [hash,rng,sa,pac,samp]
  rw [List.append_assoc (octets k.s), take_octets]
  let keys := keygen p h k
  change _ = [("pk",octets (publicBytes keys.1)),("sk",octets (secretBytes keys.2))]
  rw [sk_serialized]
  have hpk : octets (publicBytes keys.1) = octets keys.1.seedA ++ octets keys.1.b :=
    octets_cat keys.1.seedA keys.1.b
  dsimp only [keys, keygen, publicHash] at hpk ⊢
  rw [hpk]

/-- The helper may return either 16-bit representative of a residue when D=15.
The argument's storage order and physical byte length are still fixed. -/
def matrixBytes {d r c : Nat} (bs : List UInt8) (m : Matrix d r c) : Prop :=
  bs.length = 2*(r*c) ∧ ∀ i j,
    let index := 2*(i.val*c+j.val)
    BitVec.ofNat d ((bs[index]?.getD 0).toNat + 256*(bs[index+1]?.getD 0).toNat) = m i j

/-- One local obligation for each key-generation helper invocation. Inputs
are earlier raw replies, with the offsets recorded in the caller certificate.
The sampler and multiply contracts quantify over all interpretations of those
bytes. They do not refer to key generation's public or secret output. -/
structure KeygenCallContracts (p : Profile) (h : Primitives) (k : KeyCoins p)
    (f : ByteValuation) : Prop where
  entropy : resultBytes f 0 (p.secBytes+p.seedSEBytes+16) = octets k.s ++ octets k.seedSE ++ octets k.z
  seed : let rng := resultBytes f 0 (p.secBytes+p.seedSEBytes+16)
         resultBytes f 1 16 = octets (h.shake p.xof (rng.drop (p.secBytes+p.seedSEBytes)) 16)
  noise : let rng := resultBytes f 0 (p.secBytes+p.seedSEBytes+16)
          resultBytes f 2 (4*(p.n*8)) = octets (h.shake p.xof
            (0x5f :: (rng.drop p.secBytes).take p.seedSEBytes) (4*(p.n*8)))
  sampleS : ∀ (r : Bytes (4*(p.n*8))), resultBytes f 2 (4*(p.n*8)) = octets r →
    resultBytes f 3 (2*(8*p.n)) = octets (storedST p (sampleMatrix p r 0 16 8 p.n))
  sampleE : ∀ (r : Bytes (4*(p.n*8))), resultBytes f 2 (4*(p.n*8)) = octets r →
    matrixBytes (resultBytes f 4 (2*(p.n*8))) (sampleMatrix p r (p.n*8) p.d p.n 8)
  multiply : ∀ (st : Matrix 16 8 p.n) (e : Matrix p.d p.n 8) (a : Bytes 16),
    resultBytes f 3 (2*(8*p.n)) = octets (storedST p st) →
    matrixBytes (resultBytes f 4 (2*(p.n*8))) e → resultBytes f 1 16 = octets a →
    matrixBytes (resultBytes f 5 (2*(p.n*8))) (add (mul (gen p h a) (reduceSecret p st)) e)
  pack : ∀ (b : Matrix p.d p.n 8), matrixBytes (resultBytes f 5 (2*(p.n*8))) b →
    resultBytes f 6 (p.packedBytes p.n 8) = octets (KEM.pack p b)
  hash : resultBytes f 7 p.secBytes = octets (h.shake p.xof
    (resultBytes f 1 16 ++ resultBytes f 6 (p.packedBytes p.n 8)) p.secBytes)

private theorem keygen_local_replies {p : Profile} {h : Primitives} {k : KeyCoins p}
    {f : ByteValuation} (hc : KeygenCallContracts p h k f) : KeygenReplies p h k f := by
  have seed := hc.seed
  have noise := hc.noise
  dsimp only at seed noise
  rw [hc.entropy] at seed noise
  have hz : (octets k.s ++ octets k.seedSE ++ octets k.z).drop (p.secBytes+p.seedSEBytes) = octets k.z := by
    have len : (octets k.s ++ octets k.seedSE).length = p.secBytes+p.seedSEBytes := by simp
    exact List.drop_left' len
  rw [hz] at seed
  have hs : ((octets k.s ++ octets k.seedSE ++ octets k.z).drop p.secBytes).take p.seedSEBytes = octets k.seedSE := by
    have len : (octets k.s).length = p.secBytes := by simp
    rw [List.append_assoc, List.drop_left' len, take_octets]
  rw [hs] at noise
  let r := h.shake p.xof (0x5f :: octets k.seedSE) (4*(p.n*8))
  have st := hc.sampleS r noise
  have e := hc.sampleE r noise
  have b := hc.multiply _ _ _ st e seed
  exact ⟨hc.entropy,seed,st,hc.pack _ b,hc.hash⟩

/-- Raw helper-return and matrix-representation contracts at each of the eight
observed events suffice for exact ciphertext-independent keypair serialization. -/
theorem keygen_replay_of_call_contracts {σ : Type} (step : HelperStep σ) (initial : ReplayState σ)
    (p : Profile) (h : Primitives) (k : KeyCoins p)
    (localCalls : KeygenCallContracts p h k (replayEvents step initial (keyTrace p h k).events).lookup) :
    (replayTrace step initial (keyTrace p h k)).outputs =
      [("pk",octets (keygenBytes p h k).1),("sk",octets (keygenBytes p h k).2)] :=
  keygen_public_replay step initial p h k (keygen_local_replies localCalls)

end Frodo.KEM.Caller

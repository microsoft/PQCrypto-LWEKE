import CRef_to_Lean.CallerHeapDecap
import CRef_to_Lean.ShakeBytesCaller

namespace Frodo.KEM.Caller.Heap

/-! Discharge the two SHAKE operations during decryption and re-encryption.
Together with the complete six-event suffix this leaves thirteen local
arithmetic, sampling and serialization obligations at the public caller. -/

private def lastField (name : String) (off n : Nat) :=
  spanSlice off n (atom name 0 (off+n))

private def deriveWire (p : Profile) : Wire :=
  lastField "sk" (p.secBytes+p.pkBytes+2*(8*p.n)) p.secBytes ++
    atom (symbol 4) 0 p.secBytes ++ lastField "ct" (p.packedBytes 8 p.n+p.packedBytes 8 8) p.saltBytes

private def noiseWire (p : Profile) : Wire :=
  atom "#" 150 1 ++ spanSlice 0 p.seedSEBytes (atom (symbol 5) 0 (p.seedSEBytes+p.secBytes))

private theorem hash_slots (p : Profile) :
    let es := (sourceTrace p .decaps).events
    es[5]? = some ⟨xofName p,[.data (deriveWire p),.scalar (p.seedSEBytes+p.secBytes)],p.seedSEBytes+p.secBytes⟩ ∧
    es[6]? = some ⟨xofName p,[.data (noiseWire p),.scalar (noiseLength p)],noiseLength p⟩ := by
  obtain ⟨l,var,g⟩ := p
  cases l <;> cases var <;> cases g <;> exact ⟨rfl,rfl⟩

private theorem last_field {σ} (helper : HelperStep σ) (es : List Event) (initial : ReplayState σ)
    (name : String) (normal : name ≠ "#") (pub : ∀ k, name ≠ symbol k) (off n : Nat) :
    wireBytes (replayEvents helper initial es).lookup (lastField name off n) =
      (octets (argumentBuffer initial.lookup name (off+n))).drop off := by
  rw [lastField,spanSlice_bytes,atom_region,argumentBuffer_bytes _ _ normal]
  have unchanged : region (replayEvents helper initial es).lookup name 0 (off+n) =
      region initial.lookup name 0 (off+n) := by
    simp [region,spanBytes,source_input helper es initial name pub]
  rw [unchanged]
  change ((region _ name 0 (off+n)).drop off).take n = _
  apply List.take_of_length_le
  rw [List.length_drop,region_length]
  omega

/-- The remaining thirteen local obligations in decapsulation. -/
structure DecapOtherCalls (p : Profile) (ct : Bytes p.ctBytes)
    (sk : Bytes p.skBytes) (f : ByteValuation) : Prop where
  unpackFirst : matrixBytes (resultBytes f 0 (2*(8*p.n)))
    (widenWords (unpack p 8 p.n (parseCipher p ct).body.c1))
  unpackSecond : matrixBytes (resultBytes f 1 128)
    (widenWords (unpack p 8 8 (parseCipher p ct).body.c2))
  multiplyBS : ∀ (b : Matrix p.d 8 p.n), matrixBytes (resultBytes f 0 (2*(8*p.n))) (widenWords b) →
    matrixBytes (resultBytes f 2 128) (mul b (reduceSecret p (parseSecret p sk).st))
  subtract : ∀ (c bs : Matrix p.d 8 8), matrixBytes (resultBytes f 1 128) (widenWords c) →
    matrixBytes (resultBytes f 2 128) bs → matrixBytes (resultBytes f 3 128) (sub c bs)
  decode : ∀ (v : Matrix p.d 8 8), matrixBytes (resultBytes f 3 128) v →
    resultBytes f 4 p.secBytes = octets (KEM.decode p v)
  sampleS : ∀ (r : Bytes (noiseLength p)), resultBytes f 6 (noiseLength p) = octets r →
    matrixBytes (resultBytes f 7 (2*(8*p.n))) (sampleMatrix p r 0 p.d 8 p.n)
  sampleE : ∀ (r : Bytes (noiseLength p)), resultBytes f 6 (noiseLength p) = octets r →
    matrixBytes (resultBytes f 8 (2*(8*p.n))) (sampleMatrix p r (8*p.n) p.d 8 p.n)
  multiplySA : ∀ (sp ep : Matrix p.d 8 p.n), matrixBytes (resultBytes f 7 (2*(8*p.n))) sp →
    matrixBytes (resultBytes f 8 (2*(8*p.n))) ep →
    matrixBytes (resultBytes f 9 (2*(8*p.n))) (add (mul sp (gen p fipsPrimitives (parseSecret p sk).pk.seedA)) ep)
  sampleSmall : ∀ (r : Bytes (noiseLength p)), resultBytes f 6 (noiseLength p) = octets r →
    matrixBytes (resultBytes f 10 128) (sampleMatrix p r (2*(8*p.n)) p.d 8 8)
  unpackB : matrixBytes (resultBytes f 11 (2*(p.n*8))) (unpack p p.n 8 (parseSecret p sk).pk.b)
  multiplySB : ∀ (b : Matrix p.d p.n 8) (sp : Matrix p.d 8 p.n) (e : Matrix p.d 8 8),
    matrixBytes (resultBytes f 11 (2*(p.n*8))) b → matrixBytes (resultBytes f 7 (2*(8*p.n))) sp →
    matrixBytes (resultBytes f 10 128) e → matrixBytes (resultBytes f 12 128) (add (mul sp b) e)
  encode : ∀ (msg : Bytes p.secBytes), resultBytes f 4 p.secBytes = octets msg →
    matrixBytes (resultBytes f 13 128) (KEM.encode p msg)
  add : ∀ (v e : Matrix p.d 8 8), matrixBytes (resultBytes f 12 128) v →
    matrixBytes (resultBytes f 13 128) e → matrixBytes (resultBytes f 14 128) (widenWords (KEM.add v e))

/-- The caller derives its re-encryption seed/key on sk_pkh || mu' || salt
and its noise bytes on 0x96 || seedSE', using the scalar C SHAKE operation. -/
theorem source_decap_hash_inputs {σ} (p : Profile) (rest : HelperStep σ) (s : σ) (v : ByteValuation) :
    let helper := scalarHelpers rest
    let initial : ReplayState σ := ⟨s,0,valuation v⟩
    let f := (replayEvents helper initial (sourceTrace p .decaps).events).lookup
    let ct := argumentBuffer initial.lookup "ct" p.ctBytes
    let sk := argumentBuffer initial.lookup "sk" p.skBytes
    resultBytes f 5 (p.seedSEBytes+p.secBytes) = octets (fipsPrimitives.shake p.xof
      (octets (parseSecret p sk).pkh ++ resultBytes f 4 p.secBytes ++ octets (parseCipher p ct).salt)
      (p.seedSEBytes+p.secBytes)) ∧
    resultBytes f 6 (noiseLength p) = octets (fipsPrimitives.shake p.xof
      (0x96 :: (resultBytes f 5 (p.seedSEBytes+p.secBytes)).take p.seedSEBytes) (noiseLength p)) := by
  intro helper initial f ct sk
  obtain ⟨s5,s6⟩ := hash_slots p
  have h5 := source_hash_slot (scalarStep rest) s v p .decaps _ _ _ s5
  have h6 := source_hash_slot (scalarStep rest) s v p .decaps _ _ _ s6
  change resultBytes f 5 _ = octets (fipsPrimitives.shake p.xof (wireBytes f (deriveWire p)) _) at h5
  change resultBytes f 6 _ = octets (fipsPrimitives.shake p.xof (wireBytes f (noiseWire p)) _) at h6
  have sk0 (k : Nat) : "sk" ≠ symbol k := by
    intro e; have := congrArg (fun s => s.toList.head?) e; simp [symbol, String.toList_append] at this
  have ct0 (k : Nat) : "ct" ≠ symbol k := by
    intro e; have := congrArg (fun s => s.toList.head?) e; simp [symbol, String.toList_append] at this
  have keyField : wireBytes f (lastField "sk" (p.secBytes+p.pkBytes+2*(8*p.n)) p.secBytes) =
      octets (parseSecret p sk).pkh := (last_field helper _ initial _ (by decide) sk0 _ _).trans
        (raw_secret p sk).2.2
  have saltField : wireBytes f (lastField "ct" (p.packedBytes 8 p.n+p.packedBytes 8 8) p.saltBytes) =
      octets (parseCipher p ct).salt := (last_field helper _ initial _ (by decide) ct0 _ _).trans
        (raw_cipher p ct).2.2
  have append (a b : Wire) : wireBytes f (a++b) = wireBytes f a ++ wireBytes f b := List.flatMap_append
  constructor
  · rw [h5]
    simp only [deriveWire,append,keyField,saltField]
    rfl
  · rw [h6]
    simp only [noiseWire,append,spanSlice_bytes,List.drop_zero]
    rfl

/-- Public decapsulation with all SHAKE, reduction, comparison and key
selection obligations discharged, for arbitrary serialized input buffers. -/
theorem source_decaps_scalar {σ} (p : Profile) (rest : HelperStep σ) (s : σ) (v : ByteValuation) :
    let step := scalarHelpers rest
    let ct := argumentBuffer (valuation v) "ct" p.ctBytes
    let sk := argumentBuffer (valuation v) "sk" p.skBytes
    let f := (replayEvents step ⟨s,0,valuation v⟩ (sourceTrace p .decaps).events).lookup
    let result := execute (sourceProgram p .decaps) step s v
    DecapOtherCalls p ct sk f →
      result.status = 0 ∧ result.outputs = [("ss",octets (decapsBytes p fipsPrimitives sk ct))] := by
  intro step ct sk f result other
  apply source_decaps_of_prefix
  obtain ⟨deriv,noise⟩ := source_decap_hash_inputs p rest s v
  exact ⟨other.unpackFirst,other.unpackSecond,other.multiplyBS,other.subtract,other.decode,
    deriv,noise,other.sampleS,other.sampleE,other.multiplySA,other.sampleSmall,other.unpackB,
    other.multiplySB,other.encode,other.add⟩

end Frodo.KEM.Caller.Heap

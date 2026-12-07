import CRef_to_Lean.LinkedNoiseSource
import CRef_to_Lean.ScalarEncaps
import CRef_to_Lean.CallerHeapDecapHash

namespace Frodo.KEM.Caller.Heap

open NoiseC

/-- Apply the source-extracted 32-bit promoted C body to each 16-bit input
word. The physical bytes are loaded and written in little-endian order. -/
def sourceSample (p : Profile) (bs : List UInt8) (bytes : Nat) : Bytes bytes :=
  Vector.ofFn fun j =>
    let k := j.val/2
    let w := Source.word p (c_load16 (bs[2*k]?.getD 0) (bs[2*k+1]?.getD 0))
    UInt8.ofNat (w.toNat / 256^(j.val%2))

theorem sourceSample_eq (p : Profile) (bs : List UInt8) (bytes : Nat) :
    sourceSample p bs bytes = sampleRaw p bs 0 bytes := by
  simp only [sourceSample, sampleRaw, rawWord, Source.source_word_eq, Nat.zero_add]

/-- The C sampler operates in place on the supplied array of 16-bit words.
The replay driver supplies its initial bytes, word count and destination length. -/
def sampleDispatch {σ} (p : Profile) (rest : HelperStep σ) : HelperStep σ :=
  fun s op args size =>
    match op, args with
    | "frodo_sample_n", [.bytes data,.scalar count] =>
      if size = 2*count then (s,sourceSample p data size) else rest s op args size
    | _,_ => rest s op args size

abbrev sampleHelpers {σ} (p : Profile) (rest : HelperStep σ) : HelperStep σ :=
  scalarHelpers (sampleDispatch p rest)

private def sampleEvent (fromSlot total offset words : Nat) : Event :=
  ⟨"frodo_sample_n", [.data (spanSlice (2*offset) (2*words) (atom (symbol fromSlot) 0 total)),
    .scalar words],2*words⟩

private theorem sample_call {σ} (p : Profile) (rest : HelperStep σ) (s : σ)
    (data : List UInt8) (words : Nat) :
    (sampleHelpers p rest s "frodo_sample_n" [.bytes data,.scalar words] (2*words)).2 =
      sampleRaw p data 0 (2*words) := by
  simp [sampleHelpers, scalarHelpers, withScalarShake, scalarStep, sampleDispatch, sourceSample_eq]

/-- Source event operands are a byte slice of an earlier noise result.
Normalize the slice and the two-byte words once for all eight caller sites. -/
theorem sample_slot {σ} (p : Profile) (rest : HelperStep σ) (f : ByteValuation)
    (es : List Event) (i fromSlot total offset words : Nat)
    (eqs : Equations (sampleHelpers p rest) f 0 es)
    (slot : es[i]? = some (sampleEvent fromSlot total offset words)) :
    resultBytes f i (2*words) = octets (sampleRaw p (resultBytes f fromSlot total) offset (2*words)) := by
  obtain ⟨s,h⟩ := equation_at eqs slot
  simp only [sampleEvent, Nat.zero_add, List.map_cons, List.map_nil,argValue,sample_call,
    spanSlice_bytes, sampleRaw_slice] at h
  exact h

theorem matrix_slot {σ} (p : Profile) (rest : HelperStep σ) (f : ByteValuation)
    (es : List Event) (i fromSlot total offset rows cols : Nat)
    (eqs : Equations (sampleHelpers p rest) f 0 es)
    (slot : es[i]? = some (sampleEvent fromSlot total offset (rows*cols)))
    (bound : 2*(offset+rows*cols) ≤ total) :
    ∀ r : Bytes total, resultBytes f fromSlot total = octets r →
      matrixBytes (resultBytes f i (2*(rows*cols))) (sampleMatrix p r offset p.d rows cols) := by
  intro r hr
  rw [sample_slot p rest f es i fromSlot total offset (rows*cols) eqs slot,hr]
  exact sampleRaw_matrix p r offset rows cols bound

theorem key_slots (p : Profile) :
    let es := (sourceTrace p .keygen).events
    let total := 4*(p.n*8)
    es[3]? = some (sampleEvent 2 total 0 (8*p.n)) ∧
    es[4]? = some (sampleEvent 2 total (p.n*8) (p.n*8)) := by
  obtain ⟨l,var,g⟩ := p
  cases l <;> cases var <;> cases g <;> exact ⟨rfl,rfl⟩

theorem enc_slots (p : Profile) :
    let es := (sourceTrace p .encaps).events.take 14
    let total := 2*(2*(8*p.n)+64)
    es[4]? = some (sampleEvent 3 total 0 (8*p.n)) ∧
    es[5]? = some (sampleEvent 3 total (8*p.n) (8*p.n)) ∧
    es[8]? = some (sampleEvent 3 total (2*(8*p.n)) (8*8)) := by
  obtain ⟨l,var,g⟩ := p
  cases l <;> cases var <;> cases g <;> exact ⟨rfl,rfl,rfl⟩

theorem dec_slots (p : Profile) :
    let es := (sourceTrace p .decaps).events
    let total := noiseLength p
    es[7]? = some (sampleEvent 6 total 0 (8*p.n)) ∧
    es[8]? = some (sampleEvent 6 total (8*p.n) (8*p.n)) ∧
    es[10]? = some (sampleEvent 6 total (2*(8*p.n)) (8*8)) := by
  obtain ⟨l,var,g⟩ := p
  cases l <;> cases var <;> cases g <;> exact ⟨rfl,rfl,rfl⟩

structure KeygenAfterSamples (p : Profile) (k : KeyCoins p) (f : ByteValuation) : Prop where
  entropy : resultBytes f 0 (p.secBytes+p.seedSEBytes+16) = octets k.s ++ octets k.seedSE ++ octets k.z
  multiply : ∀ (st : Matrix 16 8 p.n) (e : Matrix p.d p.n 8) (a : Bytes 16),
    resultBytes f 3 (2*(8*p.n)) = octets (storedST p st) →
    matrixBytes (resultBytes f 4 (2*(p.n*8))) e → resultBytes f 1 16 = octets a →
    matrixBytes (resultBytes f 5 (2*(p.n*8))) (add (mul (gen p fipsPrimitives a) (reduceSecret p st)) e)
  pack : ∀ (b : Matrix p.d p.n 8), matrixBytes (resultBytes f 5 (2*(p.n*8))) b →
    resultBytes f 6 (p.packedBytes p.n 8) = octets (KEM.pack p b)

structure EncapAfterSamples (p : Profile) (e : EncCoins p) (f : ByteValuation) : Prop where
  entropy : resultBytes f 1 (p.secBytes+p.saltBytes) = octets e.msg ++ octets e.salt
  multiplyA : ∀ (s e' : Matrix p.d 8 p.n) (seed : Bytes 16),
    matrixBytes (resultBytes f 4 (2*(8*p.n))) s → matrixBytes (resultBytes f 5 (2*(8*p.n))) e' →
    (pkRaw p f).take 16 = octets seed →
    matrixBytes (resultBytes f 6 (2*(8*p.n))) (add (mul s (gen p fipsPrimitives seed)) e')
  packB : ∀ b : Matrix p.d 8 p.n, matrixBytes (resultBytes f 6 (2*(8*p.n))) b →
    resultBytes f 7 (p.packedBytes 8 p.n) = octets (KEM.pack p b)
  unpackB : ∀ bytes : Bytes (p.packedBytes p.n 8), (pkRaw p f).drop 16 = octets bytes →
    matrixBytes (resultBytes f 9 (2*(p.n*8))) (KEM.unpack p p.n 8 bytes)
  multiplyB : ∀ (b : Matrix p.d p.n 8) (s : Matrix p.d 8 p.n) (e'' : Matrix p.d 8 8),
    matrixBytes (resultBytes f 9 (2*(p.n*8))) b → matrixBytes (resultBytes f 4 (2*(8*p.n))) s →
    matrixBytes (resultBytes f 8 128) e'' → matrixBytes (resultBytes f 10 128) (add (mul s b) e'')
  encode : ∀ msg : Bytes p.secBytes, (resultBytes f 1 (p.secBytes+p.saltBytes)).take p.secBytes = octets msg →
    matrixBytes (resultBytes f 11 128) (KEM.encode p msg)
  add : ∀ v m : Matrix p.d 8 8, matrixBytes (resultBytes f 10 128) v →
    matrixBytes (resultBytes f 11 128) m → matrixBytes (resultBytes f 12 128) (KEM.add v m)
  packC : ∀ c : Matrix p.d 8 8, matrixBytes (resultBytes f 12 128) c →
    resultBytes f 13 (p.packedBytes 8 8) = octets (KEM.pack p c)

structure DecapAfterSamples (p : Profile) (ct : Bytes p.ctBytes)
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
  multiplySA : ∀ (sp ep : Matrix p.d 8 p.n), matrixBytes (resultBytes f 7 (2*(8*p.n))) sp →
    matrixBytes (resultBytes f 8 (2*(8*p.n))) ep →
    matrixBytes (resultBytes f 9 (2*(8*p.n))) (add (mul sp (gen p fipsPrimitives (parseSecret p sk).pk.seedA)) ep)
  unpackB : matrixBytes (resultBytes f 11 (2*(p.n*8))) (unpack p p.n 8 (parseSecret p sk).pk.b)
  multiplySB : ∀ (b : Matrix p.d p.n 8) (sp : Matrix p.d 8 p.n) (e : Matrix p.d 8 8),
    matrixBytes (resultBytes f 11 (2*(p.n*8))) b → matrixBytes (resultBytes f 7 (2*(8*p.n))) sp →
    matrixBytes (resultBytes f 10 128) e → matrixBytes (resultBytes f 12 128) (add (mul sp b) e)
  encode : ∀ (msg : Bytes p.secBytes), resultBytes f 4 p.secBytes = octets msg →
    matrixBytes (resultBytes f 13 128) (KEM.encode p msg)
  add : ∀ (v e : Matrix p.d 8 8), matrixBytes (resultBytes f 12 128) v →
    matrixBytes (resultBytes f 13 128) e → matrixBytes (resultBytes f 14 128) (widenWords (KEM.add v e))

/-- Key generation now needs the entropy tape, matrix multiplication and
packing. Both samplers and all three SHAKE calls execute their source models. -/
theorem source_keygen_samples {σ} (p : Profile) (rest : HelperStep σ) (s : σ)
    (v : ByteValuation) (k : KeyCoins p)
    (o : KeygenAfterSamples p k
      (replayEvents (sampleHelpers p rest) ⟨s,0,valuation v⟩ (sourceTrace p .keygen).events).lookup) :
    let result := execute (sourceProgram p .keygen) (sampleHelpers p rest) s v
    result.status = 0 ∧ result.outputs =
      [("pk",octets (keygenBytes p fipsPrimitives k).1),("sk",octets (keygenBytes p fipsPrimitives k).2)] := by
  apply source_keygen_scalar_shake
  have eqs := source_equations p .keygen (sampleHelpers p rest) s v
  obtain ⟨s3,s4⟩ := key_slots p
  refine ⟨o.entropy,?_,?_,o.multiply,o.pack⟩
  · intro r hr
    rw [sample_slot p rest _ _ _ _ _ _ _ eqs s3,hr,sampleRaw_stored]
  · exact matrix_slot p rest _ _ 4 2 _ (p.n*8) p.n 8 eqs s4 (by omega)

/-- All three raw sampler calls in encapsulation use the verified kernel,
including the last 64-word window used for the small matrix. -/
theorem source_encaps_samples {σ} (p : Profile) (rest : HelperStep σ) (s : σ)
    (v : ByteValuation) (e : EncCoins p)
    (o : EncapAfterSamples p e
      (replayEvents (sampleHelpers p rest) ⟨s,0,valuation v⟩ ((sourceTrace p .encaps).events.take 14)).lookup) :
    let result := execute (sourceProgram p .encaps) (sampleHelpers p rest) s v
    let pk := argumentBuffer (valuation v) "pk" p.pkBytes
    result.status = 0 ∧ result.outputs =
      [("ct",octets (encapsBytes p fipsPrimitives pk e).1),("ss",octets (encapsBytes p fipsPrimitives pk e).2)] := by
  apply source_encaps_four_hashes
  have eqs := source_encaps_prefix_equations p (sampleHelpers p rest) s v
  obtain ⟨s4,s5,s8⟩ := enc_slots p
  exact ⟨o.entropy,matrix_slot p rest _ _ 4 3 _ 0 8 p.n eqs s4 (by omega),
    matrix_slot p rest _ _ 5 3 _ (8*p.n) 8 p.n eqs s5 (by omega),
    o.multiplyA,o.packB,matrix_slot p rest _ _ 8 3 _ (2*(8*p.n)) 8 8 eqs s8 (by omega),
    o.unpackB,o.multiplyB,o.encode,o.add,o.packC⟩

/-- The three re-encryption noise matrices in decapsulation come from their
actual slices of the SHAKE output. All serialized input bytes are arbitrary. -/
theorem source_decaps_samples {σ} (p : Profile) (rest : HelperStep σ) (s : σ) (v : ByteValuation) :
    let step := sampleHelpers p rest
    let sk := argumentBuffer (valuation v) "sk" p.skBytes
    let ct := argumentBuffer (valuation v) "ct" p.ctBytes
    let f := (replayEvents step ⟨s,0,valuation v⟩ (sourceTrace p .decaps).events).lookup
    let result := execute (sourceProgram p .decaps) step s v
    DecapAfterSamples p ct sk f → result.status = 0 ∧
      result.outputs = [("ss",octets (decapsBytes p fipsPrimitives sk ct))] := by
  intro step sk ct f result o
  apply source_decaps_scalar p (sampleDispatch p rest) s v
  have eqs := source_equations p .decaps step s v
  obtain ⟨s7,s8,s10⟩ := dec_slots p
  exact ⟨o.unpackFirst,o.unpackSecond,o.multiplyBS,o.subtract,o.decode,
    matrix_slot p rest _ _ 7 6 _ 0 8 p.n eqs s7 (by unfold noiseLength; omega),
    matrix_slot p rest _ _ 8 6 _ (8*p.n) 8 p.n eqs s8 (by unfold noiseLength; omega),
    o.multiplySA,matrix_slot p rest _ _ 10 6 _ (2*(8*p.n)) 8 8 eqs s10 (by unfold noiseLength; omega),
    o.unpackB,o.multiplySB,o.encode,o.add⟩

end Frodo.KEM.Caller.Heap

import CRef_to_Lean.PackingSlots
import CRef_to_Lean.ScalarPacking
import CRef_to_Lean.ScalarSamples

namespace Frodo.KEM.Caller.Heap

/-- Install the C scalar packer and unpacker under the already established
SHAKE, sampling, reduction, comparison and selection implementations. -/
abbrev packingHelpers {σ} (p : Profile) (rest : HelperStep σ) : HelperStep σ :=
  sampleHelpers p (packingStep rest)

theorem packing_dispatch {σ} (p : Profile) (rest : HelperStep σ) :
    PackingDispatch p (packingHelpers p rest) := by
  constructor
  · intro s r c a m h hm
    exact packingStep_pack rest s p a m h hm
  · intro s r c w
    exact packingStep_unpack rest s p r c w
  · intro s r c w
    exact packingStep_unpack_reduced rest s p r c w

structure KeygenAfterPacking (p : Profile) (k : KeyCoins p) (f : ByteValuation) : Prop where
  entropy : resultBytes f 0 (p.secBytes+p.seedSEBytes+16) = octets k.s ++ octets k.seedSE ++ octets k.z
  multiply : ∀ (st : Matrix 16 8 p.n) (e : Matrix p.d p.n 8) (a : Bytes 16),
    resultBytes f 3 (2*(8*p.n)) = octets (storedST p st) →
    matrixBytes (resultBytes f 4 (2*(p.n*8))) e → resultBytes f 1 16 = octets a →
    matrixBytes (resultBytes f 5 (2*(p.n*8))) (add (mul (gen p fipsPrimitives a) (reduceSecret p st)) e)

structure EncapAfterPacking (p : Profile) (e : EncCoins p) (f : ByteValuation) : Prop where
  entropy : resultBytes f 1 (p.secBytes+p.saltBytes) = octets e.msg ++ octets e.salt
  multiplyA : ∀ (s e' : Matrix p.d 8 p.n) (seed : Bytes 16),
    matrixBytes (resultBytes f 4 (2*(8*p.n))) s → matrixBytes (resultBytes f 5 (2*(8*p.n))) e' →
    (pkRaw p f).take 16 = octets seed →
    matrixBytes (resultBytes f 6 (2*(8*p.n))) (add (mul s (gen p fipsPrimitives seed)) e')
  multiplyB : ∀ (b : Matrix p.d p.n 8) (s : Matrix p.d 8 p.n) (e'' : Matrix p.d 8 8),
    matrixBytes (resultBytes f 9 (2*(p.n*8))) b → matrixBytes (resultBytes f 4 (2*(8*p.n))) s →
    matrixBytes (resultBytes f 8 128) e'' → matrixBytes (resultBytes f 10 128) (add (mul s b) e'')
  encode : ∀ msg : Bytes p.secBytes, (resultBytes f 1 (p.secBytes+p.saltBytes)).take p.secBytes = octets msg →
    matrixBytes (resultBytes f 11 128) (KEM.encode p msg)
  add : ∀ v m : Matrix p.d 8 8, matrixBytes (resultBytes f 10 128) v →
    matrixBytes (resultBytes f 11 128) m → matrixBytes (resultBytes f 12 128) (KEM.add v m)

structure DecapAfterPacking (p : Profile) (ct : Bytes p.ctBytes)
    (sk : Bytes p.skBytes) (f : ByteValuation) : Prop where
  multiplyBS : ∀ (b : Matrix p.d 8 p.n), matrixBytes (resultBytes f 0 (2*(8*p.n))) (widenWords b) →
    matrixBytes (resultBytes f 2 128) (mul b (reduceSecret p (parseSecret p sk).st))
  subtract : ∀ (c bs : Matrix p.d 8 8), matrixBytes (resultBytes f 1 128) (widenWords c) →
    matrixBytes (resultBytes f 2 128) bs → matrixBytes (resultBytes f 3 128) (sub c bs)
  decode : ∀ (v : Matrix p.d 8 8), matrixBytes (resultBytes f 3 128) v →
    resultBytes f 4 p.secBytes = octets (KEM.decode p v)
  multiplySA : ∀ (sp ep : Matrix p.d 8 p.n), matrixBytes (resultBytes f 7 (2*(8*p.n))) sp →
    matrixBytes (resultBytes f 8 (2*(8*p.n))) ep →
    matrixBytes (resultBytes f 9 (2*(8*p.n))) (add (mul sp (gen p fipsPrimitives (parseSecret p sk).pk.seedA)) ep)
  multiplySB : ∀ (b : Matrix p.d p.n 8) (sp : Matrix p.d 8 p.n) (e : Matrix p.d 8 8),
    matrixBytes (resultBytes f 11 (2*(p.n*8))) b → matrixBytes (resultBytes f 7 (2*(8*p.n))) sp →
    matrixBytes (resultBytes f 10 128) e → matrixBytes (resultBytes f 12 128) (add (mul sp b) e)
  encode : ∀ (msg : Bytes p.secBytes), resultBytes f 4 p.secBytes = octets msg →
    matrixBytes (resultBytes f 13 128) (KEM.encode p msg)
  add : ∀ (v e : Matrix p.d 8 8), matrixBytes (resultBytes f 12 128) v →
    matrixBytes (resultBytes f 13 128) e → matrixBytes (resultBytes f 14 128) (widenWords (KEM.add v e))


/-- Key generation only requires the supplied entropy bytes and the fused
A·S+E result. Packing is interpreted by the source-linked bit coordinate
function and its inputs are read from the actual mutable caller objects. -/
theorem source_keygen_packing {σ} (p : Profile) (rest : HelperStep σ) (s : σ)
    (v : ByteValuation) (k : KeyCoins p)
    (o : KeygenAfterPacking p k
      (replayEvents (packingHelpers p rest) ⟨s,0,valuation v⟩ (sourceTrace p .keygen).events).lookup) :
    let result := execute (sourceProgram p .keygen) (packingHelpers p rest) s v
    result.status = 0 ∧ result.outputs =
      [("pk",octets (keygenBytes p fipsPrimitives k).1),("sk",octets (keygenBytes p fipsPrimitives k).2)] := by
  apply source_keygen_samples
  have facts := keygen_packing_slots p _ (packing_dispatch p rest) s v
  exact ⟨o.entropy,o.multiply,facts.pack⟩

/-- The ciphertext's two packed matrices and the incoming public matrix are
linked to their real byte windows. Five other encapsulation calls remain. -/
theorem source_encaps_packing {σ} (p : Profile) (rest : HelperStep σ) (s : σ)
    (v : ByteValuation) (e : EncCoins p)
    (o : EncapAfterPacking p e
      (replayEvents (packingHelpers p rest) ⟨s,0,valuation v⟩ ((sourceTrace p .encaps).events.take 14)).lookup) :
    let result := execute (sourceProgram p .encaps) (packingHelpers p rest) s v
    let pk := argumentBuffer (valuation v) "pk" p.pkBytes
    result.status = 0 ∧ result.outputs =
      [("ct",octets (encapsBytes p fipsPrimitives pk e).1),("ss",octets (encapsBytes p fipsPrimitives pk e).2)] := by
  apply source_encaps_samples
  have facts := encaps_packing_slots p _ (packing_dispatch p rest) s v
  exact ⟨o.entropy,o.multiplyA,facts.packB,facts.unpackB,o.multiplyB,o.encode,o.add,facts.packC⟩

/-- Public decapsulation after discharging both received ciphertext unpack
operations and the unpack of the public key embedded in the secret key. -/
theorem source_decaps_packing {σ} (p : Profile) (rest : HelperStep σ) (s : σ) (v : ByteValuation) :
    let step := packingHelpers p rest
    let sk := argumentBuffer (valuation v) "sk" p.skBytes
    let ct := argumentBuffer (valuation v) "ct" p.ctBytes
    let f := (replayEvents step ⟨s,0,valuation v⟩ (sourceTrace p .decaps).events).lookup
    let result := execute (sourceProgram p .decaps) step s v
    DecapAfterPacking p ct sk f → result.status = 0 ∧
      result.outputs = [("ss",octets (decapsBytes p fipsPrimitives sk ct))] := by
  intro step sk ct f result other
  apply source_decaps_samples
  have facts := decaps_packing_slots p _ (packing_dispatch p rest) s v
  exact ⟨facts.unpackFirst,facts.unpackSecond,other.multiplyBS,other.subtract,other.decode,
    other.multiplySA,facts.unpackB,other.multiplySB,other.encode,other.add⟩

end Frodo.KEM.Caller.Heap

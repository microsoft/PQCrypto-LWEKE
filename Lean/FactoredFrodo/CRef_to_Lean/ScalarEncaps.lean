import CRef_to_Lean.CallerHeapEvents
import CRef_to_Lean.ShakeBytes

namespace Frodo.KEM.Caller.Heap

/-- Remaining non-SHAKE operations in the scalar encapsulation caller. -/
structure EncapNonHash (p : Profile) (e : EncCoins p) (f : ByteValuation) : Prop where
  entropy : resultBytes f 1 (p.secBytes+p.saltBytes) = octets e.msg ++ octets e.salt
  sampleS : ∀ r : Bytes (2*(2*(8*p.n)+64)), resultBytes f 3 (2*(2*(8*p.n)+64)) = octets r →
    matrixBytes (resultBytes f 4 (2*(8*p.n))) (sampleMatrix p r 0 p.d 8 p.n)
  sampleE : ∀ r : Bytes (2*(2*(8*p.n)+64)), resultBytes f 3 (2*(2*(8*p.n)+64)) = octets r →
    matrixBytes (resultBytes f 5 (2*(8*p.n))) (sampleMatrix p r (8*p.n) p.d 8 p.n)
  multiplyA : ∀ (s e' : Matrix p.d 8 p.n) (seed : Bytes 16),
    matrixBytes (resultBytes f 4 (2*(8*p.n))) s → matrixBytes (resultBytes f 5 (2*(8*p.n))) e' →
    (pkRaw p f).take 16 = octets seed →
    matrixBytes (resultBytes f 6 (2*(8*p.n))) (add (mul s (gen p fipsPrimitives seed)) e')
  packB : ∀ b : Matrix p.d 8 p.n, matrixBytes (resultBytes f 6 (2*(8*p.n))) b →
    resultBytes f 7 (p.packedBytes 8 p.n) = octets (KEM.pack p b)
  sampleE2 : ∀ r : Bytes (2*(2*(8*p.n)+64)), resultBytes f 3 (2*(2*(8*p.n)+64)) = octets r →
    matrixBytes (resultBytes f 8 128) (sampleMatrix p r (2*(8*p.n)) p.d 8 8)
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

private def hashEvent (p : Profile) (w : Wire) (n : Nat) : Event :=
  ⟨xofName p,[.data w,.scalar n],n⟩

private def encStart (p : Profile) : List Event :=
  [hashEvent p [⟨"pk",0,p.pkBytes⟩] p.secBytes,
   ⟨"randombytes",[.scalar (p.secBytes+p.saltBytes)],p.secBytes+p.saltBytes⟩,
   hashEvent p [⟨"@0",0,p.secBytes⟩,⟨"@1",0,p.secBytes+p.saltBytes⟩] (p.seedSEBytes+p.secBytes),
   hashEvent p [⟨"#",150,1⟩,⟨"@2",0,p.seedSEBytes⟩] (2*(2*(8*p.n)+64))]

private theorem first_four (p : Profile) :
    (((sourceTrace p .encaps).events.take 14).take 4) = encStart p := by
  obtain ⟨l,v,g⟩ := p
  cases l <;> cases v <;> cases g <;> rfl

private theorem takeEquations {σ} (h : HelperStep σ) (f : ByteValuation) (n k : Nat) (es : List Event) :
    Equations h f n es → Equations h f n (es.take k) := by
  intro hs
  induction k generalizing n es with
  | zero => trivial
  | succ k ih =>
    cases es with
    | nil => trivial
    | cons e es => exact ⟨hs.1,ih _ _ hs.2⟩

private theorem fullSpan (f : ByteValuation) (s : String) (n : Nat) :
    wireBytes f (atom s 0 n) = spanBytes f ⟨s,0,n⟩ := by
  cases n <;> simp [wireBytes,atom,spanBytes]

private theorem dataSlice (f : ByteValuation) (s : String) (m n : Nat) :
    (spanBytes f ⟨s,0,m+n⟩).take m = spanBytes f ⟨s,0,m⟩ := by
  simp only [spanBytes,← List.map_take]
  rw [← List.range'_append_1 (s:=0) (m:=m) (n:=n)]
  simp

private theorem slot {σ} (p : Profile) (rest : HelperStep σ) (f : ByteValuation)
    (i n : Nat) (w : Wire)
    (he : ∃ s, resultBytes f i (hashEvent p w n).bytes = octets
      (withScalarShake rest s (hashEvent p w n).op ((hashEvent p w n).args.map (argValue f)) n).2) :
    resultBytes f i n = octets (fipsPrimitives.shake p.xof (wireBytes f w) n) := by
  obtain ⟨s,hs⟩ := he
  simpa only [hashEvent,List.map_cons,List.map_nil,argValue,withScalarShake_call] using hs

private theorem localContracts {σ} (p : Profile) (rest : HelperStep σ) (e : EncCoins p)
    (f : ByteValuation) (eqs : Equations (withScalarShake rest) f 0 (encStart p))
    (o : EncapNonHash p e f) : EncapCallContracts p fipsPrimitives e f := by
  have h0 := slot p rest f 0 _ _ eqs.1
  have h2 := slot p rest f 2 _ _ eqs.2.2.1
  have h3 := slot p rest f 3 _ _ eqs.2.2.2.1
  constructor
  · rw [pkRaw,fullSpan]
    simpa only [wireBytes,List.flatMap_cons,List.flatMap_nil,List.append_nil] using h0
  · exact o.entropy
  · simp only [resultBytes,fullSpan] at h2 ⊢
    simpa only [wireBytes,List.flatMap_cons,List.flatMap_nil,List.append_nil,
      show "@" ++ toString 0 = "@0" by decide, show "@" ++ toString 1 = "@1" by decide] using h2
  · have literal : spanBytes f ⟨"#",150,1⟩ = [0x96] := rfl
    simp only [resultBytes,fullSpan,dataSlice] at h3 ⊢
    simpa only [wireBytes,List.flatMap_cons,List.flatMap_nil,List.append_nil,
      literal,List.singleton_append,dataSlice, show "@" ++ toString 2 = "@2" by decide] using h3
  · exact o.sampleS
  · exact o.sampleE
  · exact o.multiplyA
  · exact o.packB
  · exact o.sampleE2
  · exact o.unpackB
  · exact o.multiplyB
  · exact o.encode
  · exact o.add
  · exact o.packC

/-- Functional meaning of the first fourteen extracted replies, including the
three scalar SHAKE calls that precede the final shared-secret hash. -/
theorem source_encaps_local_hashes {σ} (p : Profile) (rest : HelperStep σ) (s : σ)
    (v : ByteValuation) (coins : EncCoins p)
    (nonHash : EncapNonHash p coins
      (replayEvents (withScalarShake rest) ⟨s,0,valuation v⟩ ((sourceTrace p .encaps).events.take 14)).lookup) :
    EncapCallContracts p fipsPrimitives coins
      (replayEvents (withScalarShake rest) ⟨s,0,valuation v⟩ ((sourceTrace p .encaps).events.take 14)).lookup := by
  apply localContracts p rest coins _ _ nonHash
  rw [← first_four]
  apply takeEquations
  exact source_encaps_prefix_equations p (withScalarShake rest) s v

/-- The public ciphertext and shared secret under the eleven remaining
non-hash event contracts. All four SHAKE calls use the scalar source model. -/
theorem source_encaps_four_hashes {σ} (p : Profile) (rest : HelperStep σ) (s : σ)
    (v : ByteValuation) (coins : EncCoins p)
    (nonHash : EncapNonHash p coins
      (replayEvents (withScalarShake rest) ⟨s,0,valuation v⟩ ((sourceTrace p .encaps).events.take 14)).lookup) :
    let result := execute (sourceProgram p .encaps) (withScalarShake rest) s v
    let pk := argumentBuffer (valuation v) "pk" p.pkBytes
    result.status = 0 ∧ result.outputs =
      [("ct",octets (encapsBytes p fipsPrimitives pk coins).1),("ss",octets (encapsBytes p fipsPrimitives pk coins).2)] := by
  apply source_encaps_bytes p (withScalarShake rest) s v coins (withScalarShake_contract rest p)
  exact source_encaps_local_hashes p rest s v coins nonHash

end Frodo.KEM.Caller.Heap

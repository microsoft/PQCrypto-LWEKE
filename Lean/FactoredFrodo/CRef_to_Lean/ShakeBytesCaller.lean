import CRef_to_Lean.ShakeBytes
import CRef_to_Lean.CallerHeapEvents

set_option Elab.async false

namespace Frodo.KEM.Caller.Heap

/-- Any SHAKE call in the extracted caller, including intermediate calls.
All of its source operands and result are read in the final trace valuation.
The specification holds for every path and every reachable output length. -/
theorem source_hash_slot {σ} (rest : HelperStep σ) (s : σ) (v : ByteValuation)
    (p : Profile) (path : SourcePath) (i n : Nat) (wr : Wire)
    (slot : (sourceTrace p path).events[i]? = some ⟨xofName p,[.data wr,.scalar n],n⟩) :
    let f := (replayEvents (withScalarShake rest) ⟨s,0,valuation v⟩ (sourceTrace p path).events).lookup
    resultBytes f i n = octets (fipsPrimitives.shake p.xof (wireBytes f wr) n) := by
  obtain ⟨state,h⟩ := equation_at (source_equations p path (withScalarShake rest) s v) slot
  simp only [Nat.zero_add, List.map_cons, List.map_nil, argValue, withScalarShake_call] at h
  exact h

private def entSize (p : Profile) := p.secBytes+p.seedSEBytes+16
private def seedWire (p : Profile) : Wire :=
  spanSlice (p.secBytes+p.seedSEBytes) 16 (atom "@0" 0 (entSize p))
private def noiseWire (p : Profile) : Wire :=
  atom "#" 95 1 ++ spanSlice p.secBytes p.seedSEBytes (atom "@0" 0 (entSize p))
private def publicWire (p : Profile) : Wire :=
  atom "@1" 0 16 ++ atom "@6" 0 (p.packedBytes p.n 8)

private theorem key_hash_calls (p : Profile) :
    let es := (sourceTrace p .keygen).events
    es[1]? = some ⟨xofName p,[.data (seedWire p),.scalar 16],16⟩ ∧
    es[2]? = some ⟨xofName p,[.data (noiseWire p),.scalar (4*(p.n*8))],4*(p.n*8)⟩ ∧
    es[7]? = some ⟨xofName p,[.data (publicWire p),.scalar p.secBytes],p.secBytes⟩ := by
  obtain ⟨l,var,g⟩ := p
  cases l <;> cases var <;> cases g <;> exact ⟨rfl,rfl,rfl⟩

private theorem result_size (f : ByteValuation) (i n : Nat) : (resultBytes f i n).length = n := by
  cases n <;> simp [resultBytes, atom, wireBytes, spanBytes]

private theorem seed_input (p : Profile) (f : ByteValuation) :
    wireBytes f (seedWire p) = (resultBytes f 0 (entSize p)).drop (p.secBytes+p.seedSEBytes) := by
  unfold seedWire
  rw [spanSlice_bytes]
  change ((resultBytes f 0 (entSize p)).drop _).take 16 = _
  apply List.take_of_length_le
  rw [List.length_drop,result_size]
  unfold entSize
  omega

private theorem noise_input (p : Profile) (f : ByteValuation) :
    wireBytes f (noiseWire p) =
      0x5f :: ((resultBytes f 0 (entSize p)).drop p.secBytes).take p.seedSEBytes := by
  change wireBytes f (atom "#" 95 1 ++ _) = _
  rw [show ∀ a b, wireBytes f (a++b) = wireBytes f a ++ wireBytes f b from fun a b => List.flatMap_append,
    spanSlice_bytes]
  rfl

private theorem public_input (p : Profile) (f : ByteValuation) :
    wireBytes f (publicWire p) = resultBytes f 1 16 ++ resultBytes f 6 (p.packedBytes p.n 8) :=
  List.flatMap_append

/-- The remaining five local obligations in key generation once SHAKE is linked. -/
structure KeygenOtherCalls (p : Profile) (k : KeyCoins p) (f : ByteValuation) : Prop where
  entropy : resultBytes f 0 (p.secBytes+p.seedSEBytes+16) = octets k.s ++ octets k.seedSE ++ octets k.z
  sampleS : ∀ (r : Bytes (4*(p.n*8))), resultBytes f 2 (4*(p.n*8)) = octets r →
    resultBytes f 3 (2*(8*p.n)) = octets (storedST p (sampleMatrix p r 0 16 8 p.n))
  sampleE : ∀ (r : Bytes (4*(p.n*8))), resultBytes f 2 (4*(p.n*8)) = octets r →
    matrixBytes (resultBytes f 4 (2*(p.n*8))) (sampleMatrix p r (p.n*8) p.d p.n 8)
  multiply : ∀ (st : Matrix 16 8 p.n) (e : Matrix p.d p.n 8) (a : Bytes 16),
    resultBytes f 3 (2*(8*p.n)) = octets (storedST p st) →
    matrixBytes (resultBytes f 4 (2*(p.n*8))) e → resultBytes f 1 16 = octets a →
    matrixBytes (resultBytes f 5 (2*(p.n*8))) (add (mul (gen p fipsPrimitives a) (reduceSecret p st)) e)
  pack : ∀ (b : Matrix p.d p.n 8), matrixBytes (resultBytes f 5 (2*(p.n*8))) b →
    resultBytes f 6 (p.packedBytes p.n 8) = octets (KEM.pack p b)

/-- Fill in the three hash slots from the extracted SHAKE calls. All eight
postconditions describe individual calls on the caller's actual byte windows. -/
theorem keygen_call_contracts {σ} (p : Profile) (rest : HelperStep σ) (s : σ)
    (v : ByteValuation) (coins : KeyCoins p)
    (calls : KeygenOtherCalls p coins
      (replayEvents (withScalarShake rest) ⟨s,0,valuation v⟩ (sourceTrace p .keygen).events).lookup) :
    KeygenCallContracts p fipsPrimitives coins
      (replayEvents (withScalarShake rest) ⟨s,0,valuation v⟩ (sourceTrace p .keygen).events).lookup := by
  obtain ⟨s1,s2,s7⟩ := key_hash_calls p
  refine ⟨calls.entropy, ?_, ?_, calls.sampleS, calls.sampleE, calls.multiply, calls.pack, ?_⟩
  · have h := source_hash_slot rest s v p .keygen _ _ _ s1
    dsimp only at h; rw [seed_input] at h; exact h
  · have h := source_hash_slot rest s v p .keygen _ _ _ s2
    dsimp only at h; rw [noise_input] at h; exact h
  · have h := source_hash_slot rest s v p .keygen _ _ _ s7
    dsimp only at h; rw [public_input] at h; exact h

/-- Three SHAKE outputs in each keygen execution are supplied by the proven
C scalar function: seed expansion, noise expansion and public-key hashing. -/
theorem source_keygen_scalar_shake {σ} (p : Profile) (rest : HelperStep σ) (s : σ)
    (v : ByteValuation) (coins : KeyCoins p)
    (calls : KeygenOtherCalls p coins
      (replayEvents (withScalarShake rest) ⟨s,0,valuation v⟩ (sourceTrace p .keygen).events).lookup) :
    let result := execute (sourceProgram p .keygen) (withScalarShake rest) s v
    result.status = 0 ∧ result.outputs =
      [("pk",octets (keygenBytes p fipsPrimitives coins).1),("sk",octets (keygenBytes p fipsPrimitives coins).2)] := by
  exact source_keygen_bytes p _ s v coins (keygen_call_contracts p rest s v coins calls)

theorem source_encaps_scalar_shake {σ} (p : Profile) (rest : HelperStep σ) (s : σ)
    (v : ByteValuation) (coins : EncCoins p)
    (calls : EncapCallContracts p fipsPrimitives coins
      (replayEvents (withScalarShake rest) ⟨s,0,valuation v⟩ ((sourceTrace p .encaps).events.take 14)).lookup) :
    let result := execute (sourceProgram p .encaps) (withScalarShake rest) s v
    let pk := argumentBuffer (valuation v) "pk" p.pkBytes
    result.status = 0 ∧ result.outputs =
      [("ct",octets (encapsBytes p fipsPrimitives pk coins).1),("ss",octets (encapsBytes p fipsPrimitives pk coins).2)] :=
  source_encaps_bytes p _ s v coins (withScalarShake_contract rest p) calls

end Frodo.KEM.Caller.Heap

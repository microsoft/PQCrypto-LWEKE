import CRef_to_Lean.KeygenReplay
import CRef_to_Lean.DecapRawMasks

/-! Raw reply contracts for the first fifteen helper invocations of the
patched decapsulation caller. Each condition describes one operation on its
earlier input bytes. Fixed public input offsets are identified by `raw_cipher`,
`raw_secret`, `raw_public` and the word lemma `decap_sk_word_at`. -/
namespace Frodo.KEM.Caller

abbrev noiseLength (p : Profile) := 2*(2*(8*p.n)+64)

structure DecapPrefix (p : Profile) (h : Primitives) (ct : Bytes p.ctBytes)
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
  derive : resultBytes f 5 (p.seedSEBytes+p.secBytes) = octets (h.shake p.xof
    (octets (parseSecret p sk).pkh ++ resultBytes f 4 p.secBytes ++ octets (parseCipher p ct).salt)
    (p.seedSEBytes+p.secBytes))
  noise : resultBytes f 6 (noiseLength p) = octets (h.shake p.xof
    (0x96 :: (resultBytes f 5 (p.seedSEBytes+p.secBytes)).take p.seedSEBytes) (noiseLength p))
  sampleS : ∀ (r : Bytes (noiseLength p)), resultBytes f 6 (noiseLength p) = octets r →
    matrixBytes (resultBytes f 7 (2*(8*p.n))) (sampleMatrix p r 0 p.d 8 p.n)
  sampleE : ∀ (r : Bytes (noiseLength p)), resultBytes f 6 (noiseLength p) = octets r →
    matrixBytes (resultBytes f 8 (2*(8*p.n))) (sampleMatrix p r (8*p.n) p.d 8 p.n)
  multiplySA : ∀ (sp ep : Matrix p.d 8 p.n), matrixBytes (resultBytes f 7 (2*(8*p.n))) sp →
    matrixBytes (resultBytes f 8 (2*(8*p.n))) ep →
    matrixBytes (resultBytes f 9 (2*(8*p.n))) (add (mul sp (gen p h (parseSecret p sk).pk.seedA)) ep)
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

private theorem split_fields (v : Bytes (n+m)) :
    (octets v).take n = octets (splitAt (n:=n) v).1 ∧ (octets v).drop n = octets (splitAt (n:=n) v).2 := by
  have eq := octets_split (n:=n) v
  constructor
  · conv => lhs; rw [eq]
    exact take_octets _ _
  · conv => lhs; rw [eq]
    exact List.drop_left' (octets_size _)

/-- The source re-encryption returns the two matrices specified by `encrypt`
and the independently derived key. The first matrix is represented mod q and
the second by canonical 16-bit words, as required at the comparison step. -/
theorem decap_prefix_result {p : Profile} {h : Primitives} {ct : Bytes p.ctBytes}
    {sk : Bytes p.skBytes} {f : ByteValuation} (hc : DecapPrefix p h ct sk f) :
    let sec := parseSecret p sk
    let received := parseCipher p ct
    let msg := decrypt sec.st received.body
    let pair := KEM.derive p h sec.pkh msg received.salt
    ∃ (bp : Matrix p.d 8 p.n) (cc : Matrix p.d 8 8),
      matrixBytes (resultBytes f 9 (2*(8*p.n))) bp ∧
      matrixBytes (resultBytes f 14 128) (widenWords cc) ∧
      (resultBytes f 5 (p.seedSEBytes+p.secBytes)).drop p.seedSEBytes = octets pair.2 ∧
      (⟨KEM.pack p bp,KEM.pack p cc⟩ : CipherBody p) = encrypt h sec.pk msg pair.1 := by
  let sec := parseSecret p sk
  let received := parseCipher p ct
  let msg := decrypt sec.st received.body
  let raw := h.shake p.xof (octets sec.pkh ++ octets msg ++ octets received.salt) (p.seedSEBytes+p.secBytes)
  let pair := splitAt (n:=p.seedSEBytes) raw
  have bs := hc.multiplyBS _ hc.unpackFirst
  have subtracted := hc.subtract _ _ hc.unpackSecond bs
  have hm : resultBytes f 4 p.secBytes = octets msg := hc.decode _ subtracted
  have hd : resultBytes f 5 (p.seedSEBytes+p.secBytes) = octets raw := by
    rw [hc.derive,hm]
  have fields := split_fields (n:=p.seedSEBytes) raw
  let r := h.shake p.xof (0x96 :: octets pair.1) (noiseLength p)
  have hr : resultBytes f 6 (noiseLength p) = octets r := by
    rw [hc.noise,hd,fields.1]
  have sp := hc.sampleS _ hr
  have e := hc.sampleE _ hr
  have b := hc.multiplySA _ _ sp e
  have small := hc.sampleSmall _ hr
  have v := hc.multiplySB _ _ _ hc.unpackB sp small
  have c := hc.add _ _ v (hc.encode msg hm)
  exact ⟨_,_,b,c, hd ▸ fields.2,rfl⟩

/-- Replaying the complete source-certified trace yields Algorithm 10's shared
secret for every input byte string under the local 21 call contracts, including
noncanonical high bits in the first regenerated matrix and arbitrary values in
the incoming secret key. -/
theorem decap_replay_of_call_contracts {σ : Type} (step : HelperStep σ) (initial : ReplayState σ)
    (p : Profile) (h : Primitives) (ct : Bytes p.ctBytes) (sk : Bytes p.skBytes)
    (pref : DecapPrefix p h ct sk (replayEvents step initial (decTrace p h ct sk).events).lookup)
    (tail : DecapTail p h ct sk (replayEvents step initial (decTrace p h ct sk).events).lookup) :
    (replayTrace step initial (decTrace p h ct sk)).outputs = [("ss",octets (decapsBytes p h sk ct))] := by
  let f := (replayEvents step initial (decTrace p h ct sk).events).lookup
  obtain ⟨bp,cc,bp9,cc14,kg,body⟩ := decap_prefix_result pref
  have hh := decap_tail_result tail bp9 cc14 pref.unpackFirst pref.unpackSecond kg
  rw [body] at hh
  change [("ss", wireBytes f (normalWire (atom "@20" 0 p.secBytes)))] = _
  rw [normalWire_bytes]
  change [("ss",resultBytes f 20 p.secBytes)] = _
  rw [hh]
  simp only [decapsBytes,decaps,finish,cipherBytes_parseCipher]

/-- Read a public API argument directly from the replay's initial byte memory.
This fixes the link between the trace inputs and the bytes passed to Algorithm 10. -/
def argumentBuffer (f : ByteValuation) (name : String) (n : Nat) : Bytes n :=
  Vector.ofFn fun i => f name i.val

theorem argumentBuffer_bytes (f : ByteValuation) (name : String) (ordinary : name ≠ "#") (n : Nat) :
    octets (argumentBuffer f name n) = spanBytes f ⟨name,0,n⟩ := by
  apply List.ext_getElem
  · simp [spanBytes]
  · intro i hi hj
    change (Vector.ofFn fun j : Fin n => f name j.val).toList[i] = _
    simp [Vector.toList_ofFn,spanBytes,ordinary]

/-- Starting with arbitrary C input bytes, the two local contract lists imply
exactly the decapsulation result on those very buffers. The call counter starts
at zero, as required by the source-certificate names. -/
theorem decap_replay_from_memory {σ : Type} (step : HelperStep σ) (oracle : σ)
    (lookup : ByteValuation) (p : Profile) (h : Primitives) :
    let ct := argumentBuffer lookup "ct" p.ctBytes
    let sk := argumentBuffer lookup "sk" p.skBytes
    let initial : ReplayState σ := ⟨oracle,0,lookup⟩
    let t := decTrace p h ct sk
    let f := (replayEvents step initial t.events).lookup
    DecapPrefix p h ct sk f → DecapTail p h ct sk f →
      (replayTrace step initial t).outputs = [("ss",octets (decapsBytes p h sk ct))] := by
  intro ct sk initial t f pre tail
  exact decap_replay_of_call_contracts step initial p h ct sk pre tail

end Frodo.KEM.Caller

import CRef_to_Lean.WireSpans
import CRef_to_Lean.CallerCertificates

/-! Byte-valued replay at the public output boundary. The final SHAKE call is
evaluated on its concrete byte arguments in the extracted source trace. -/
namespace Frodo.KEM.Caller

def xofName (p : Profile) : String :=
  match p.xof with | .shake128 => "shake128" | .shake256 => "shake256"

def region (f : ByteValuation) (name : String) (off n : Nat) : List UInt8 :=
  spanBytes f ⟨name,off,n⟩

def regionWire (name : String) (off n : Nat) : Wire := [⟨name,off,n⟩]

private theorem resultRegion {σ : Type} (helper : HelperStep σ) (m : ReplayState σ)
    (e : Event) (name : String) (hname : name = "@" ++ toString m.next) (htag : name ≠ "#") :
    region (applyEvent helper m e).lookup name 0 e.bytes =
    octets (helper m.oracle e.op (e.args.map (argValue m.lookup)) e.bytes).2 := by
  apply List.ext_getElem
  · simp [region, spanBytes, octets]
  · intro i hi _
    have hn : i < e.bytes := by simpa [region,spanBytes] using hi
    have hh : "@" ++ m.next.repr ≠ "#" := by simpa [toString] using (hname ▸ htag)
    simp [region, spanBytes, octets, applyEvent, hname, hh, hn, Vector.get]

private theorem replay_next {σ : Type} (helper : HelperStep σ) (m : ReplayState σ) (es : List Event) :
    (replayEvents helper m es).next = m.next+es.length := by
  induction es generalizing m with
  | nil => simp [replayEvents]
  | cons e es ih =>
    change (replayEvents helper (applyEvent helper m e) es).next = _
    rw [ih]
    simp [applyEvent, Nat.add_assoc, Nat.add_comm 1]

private theorem replay_input {σ : Type} (helper : HelperStep σ) (name : String)
    (hpub : ∀ i : Nat, name ≠ "@" ++ toString i) (m : ReplayState σ)
    (es : List Event) (i : Nat) :
    (replayEvents helper m es).lookup name i = m.lookup name i := by
  induction es generalizing m with
  | nil => rfl
  | cons e es ih =>
    change (replayEvents helper (applyEvent helper m e) es).lookup name i = _
    rw [ih]
    have hm : name ≠ "@" ++ m.next.repr := by simpa [toString] using hpub m.next
    simp [applyEvent, hm]

private theorem ctPublic (j : Nat) : "ct" ≠ "@" ++ toString j := by
  intro he
  have h := congrArg (fun s => s.toList.head?) he
  simp [String.toList_append] at h

abbrev ShakeContract {σ : Type} (helper : HelperStep σ) (p : Profile) (h : Primitives) : Prop :=
  ∀ s data, (helper s (xofName p) [.bytes data,.scalar p.secBytes] p.secBytes).2 =
    h.shake p.xof data p.secBytes

private def selectDec (p : Profile) : Event :=
  ⟨"ct_select",[.data (regionWire "@5" p.seedSEBytes p.secBytes), .data (regionWire "sk" 0 p.secBytes),
    .scalar p.secBytes, .data (regionWire "@18" 0 1)],p.secBytes⟩

private def finalDec (p : Profile) : Event :=
  ⟨xofName p,[.data [⟨"ct",0,p.ctBytes⟩,⟨"@19",0,p.secBytes⟩],.scalar p.secBytes],p.secBytes⟩

set_option maxHeartbeats 1800000 in
private theorem dec_tail (p : Profile) (ct : Bytes p.ctBytes) (sk : Bytes p.skBytes) :
    let t := decTrace p fipsPrimitives ct sk
    t = ⟨t.events.take 20 ++ [finalDec p], [("ss",regionWire "@20" 0 p.secBytes)],0⟩ ∧
      (t.events.take 20).length = 20 ∧
      t.events.take 20 = t.events.take 19 ++ [selectDec p] ∧ (t.events.take 19).length = 19 := by
  obtain ⟨l,v,g⟩ := p
  cases l <;> cases v <;> cases g <;>
    simp only [cert_640_standard_aes_decaps_0, cert_640_standard_shake_decaps_0,
      cert_640_ephemeral_aes_decaps_0, cert_640_ephemeral_shake_decaps_0,
      cert_976_standard_aes_decaps_0, cert_976_standard_shake_decaps_0,
      cert_976_ephemeral_aes_decaps_0, cert_976_ephemeral_shake_decaps_0,
      cert_1344_standard_aes_decaps_0, cert_1344_standard_shake_decaps_0,
      cert_1344_ephemeral_aes_decaps_0, cert_1344_ephemeral_shake_decaps_0] <;>
    exact ⟨rfl,rfl,rfl,rfl⟩


/-- Given the raw SHAKE contract, the returned secret is its value on the
original ciphertext followed by exactly the output of source event 19
(`ct_select`). The other helpers and their internal state are arbitrary. -/
theorem replay_dec_final {σ : Type} (helper : HelperStep σ) (p : Profile) (h : Primitives)
    (good : ShakeContract helper p h) (oracle : σ) (lookup : ByteValuation)
    (ct : Bytes p.ctBytes) (sk : Bytes p.skBytes) :
    let m : ReplayState σ := ⟨oracle,0,lookup⟩
    let t := decTrace p fipsPrimitives ct sk
    let before := replayEvents helper m (t.events.take 20)
    (replayTrace helper m t).outputs =
      [("ss",octets (h.shake p.xof (region lookup "ct" 0 p.ctBytes ++
        region before.lookup "@19" 0 p.secBytes) p.secBytes))] := by
  dsimp only
  generalize em : (ReplayState.mk oracle 0 lookup) = m
  generalize et : decTrace p fipsPrimitives ct sk = t
  have ⟨tail,hlen,_,_⟩ := dec_tail p ct sk
  simp only [et] at tail hlen
  let earlier := t.events.take 20
  let before := replayEvents helper m earlier
  have hn : before.next = 20 := by simpa [before, em.symm, replay_next,earlier] using hlen
  have hc : region before.lookup "ct" 0 p.ctBytes = region lookup "ct" 0 p.ctBytes := by
    simp [region,spanBytes,before,replay_input helper "ct" ctPublic, em.symm]
  change (replayTrace helper m t).outputs = [("ss",octets (h.shake p.xof
    (region lookup "ct" 0 p.ctBytes ++ region before.lookup "@19" 0 p.secBytes) p.secBytes))]
  rw [show t = ⟨earlier ++ [finalDec p],[("ss",regionWire "@20" 0 p.secBytes)],0⟩ from tail]
  change [("ss",wireBytes (replayEvents helper m (earlier ++ [finalDec p])).lookup
    (regionWire "@20" 0 p.secBytes))] = _
  have hstep : replayEvents helper m (earlier ++ [finalDec p]) = applyEvent helper before (finalDec p) := by
    simp [replayEvents, before]
  rw [hstep]
  simp only [regionWire,wireBytes,List.flatMap_cons,List.flatMap_nil,List.append_nil]
  change [("ss",region (applyEvent helper before (finalDec p)).lookup "@20" 0 p.secBytes)] = _
  have hout := resultRegion helper before (finalDec p) "@20" (by rw [hn]; rfl) (by decide)
  change region (applyEvent helper before (finalDec p)).lookup "@20" 0 p.secBytes = _ at hout
  rw [hout]
  simp only [finalDec,List.map_cons,List.map_nil,argValue,wireBytes,List.flatMap_cons,
    List.flatMap_nil,List.append_nil]
  rw [good]
  change [("ss",octets (h.shake p.xof (region before.lookup "ct" 0 p.ctBytes ++
    region before.lookup "@19" 0 p.secBytes) p.secBytes))] = _
  rw [hc]

private theorem skPublic (j : Nat) : "sk" ≠ "@" ++ toString j := by
  intro he
  have h := congrArg (fun s => s.toList.head?) he
  simp [String.toList_append] at h

/-- Primitive contract for the two masks the C comparison can produce.
Only the mask-selected input is required to have the returned byte sequence. -/
abbrev SelectContract {σ : Type} (helper : HelperStep σ) (p : Profile) : Prop :=
  ∀ state candidate fallback (mask : UInt8), mask = 0 ∨ mask = 255 →
    octets (helper state "ct_select" [.bytes candidate,.bytes fallback,.scalar p.secBytes,.bytes [mask]]
      p.secBytes).2 = (if mask = 0 then candidate else fallback)

/-- Given only the two final primitive contracts and a valid comparison mask,
the raw decapsulation trace returns SHAKE of the caller's ciphertext followed
by the derived candidate on equality, or the original secret-key prefix on
mismatch. The preceding helpers can be arbitrary stateful functions. -/
theorem replay_dec_selection {σ : Type} (helper : HelperStep σ) (p : Profile) (h : Primitives)
    (hashOK : ShakeContract helper p h) (selOK : SelectContract helper p) (oracle : σ)
    (lookup : ByteValuation) (ct : Bytes p.ctBytes) (sk : Bytes p.skBytes)
    (ctInput : region lookup "ct" 0 p.ctBytes = octets ct) (mask : UInt8) (maskOK : mask = 0 ∨ mask = 255) :
    let m : ReplayState σ := ⟨oracle,0,lookup⟩
    let t := decTrace p fipsPrimitives ct sk
    let before := replayEvents helper m (t.events.take 19)
    region before.lookup "@18" 0 1 = [mask] →
      (replayTrace helper m t).outputs = [("ss",octets (h.shake p.xof (octets ct ++
        (if mask = 0 then region before.lookup "@5" p.seedSEBytes p.secBytes
         else region lookup "sk" 0 p.secBytes)) p.secBytes))] := by
  dsimp only
  intro guard
  rw [replay_dec_final helper p h hashOK oracle lookup ct sk, ctInput]
  have ⟨_,_,tail,hlen⟩ := dec_tail p ct sk
  generalize et : decTrace p fipsPrimitives ct sk = t at *
  let m : ReplayState σ := ⟨oracle,0,lookup⟩
  let earlier := t.events.take 19
  let before := replayEvents helper m earlier
  let after := applyEvent helper before (selectDec p)
  have hn : before.next = 19 := by simpa [before,replay_next,m,earlier] using hlen
  have hstep : replayEvents helper m (t.events.take 20) = after := by
    rw [tail]
    simp [replayEvents,earlier,before,after]
  have hout := resultRegion helper before (selectDec p) "@19" (by rw [hn]; rfl) (by decide)
  change region after.lookup "@19" 0 p.secBytes = _ at hout
  have hs : region before.lookup "sk" 0 p.secBytes = region lookup "sk" 0 p.secBytes := by
    simp [region,spanBytes,before,replay_input helper "sk" skPublic,m]
  change region before.lookup "@18" 0 1 = [mask] at guard
  simp only [selectDec,List.map_cons,List.map_nil,argValue,wireBytes,regionWire,List.flatMap_cons,
    List.flatMap_nil,List.append_nil] at hout
  change region after.lookup "@19" 0 p.secBytes = octets (helper before.oracle "ct_select"
    [.bytes (region before.lookup "@5" p.seedSEBytes p.secBytes), .bytes (region before.lookup "sk" 0 p.secBytes),
      .scalar p.secBytes,.bytes (region before.lookup "@18" 0 1)] p.secBytes).2 at hout
  rw [guard,hs,selOK _ _ _ _ maskOK] at hout
  change [("ss",octets (h.shake p.xof (octets ct ++ region (replayEvents helper m (t.events.take 20)).lookup
    "@19" 0 p.secBytes) p.secBytes))] = _
  rw [hstep,hout]

/-- The two packed matrices followed by the standard-variant salt, if present. -/
def encOutputWire (p : Profile) : Wire :=
  [⟨"@7",0,p.packedBytes 8 p.n⟩,⟨"@13",0,p.packedBytes 8 8⟩] ++
    atom "@1" p.secBytes p.saltBytes

private def finalEnc (p : Profile) : Event :=
  ⟨xofName p,[.data (encOutputWire p ++ regionWire "@2" p.seedSEBytes p.secBytes),
    .scalar p.secBytes],p.secBytes⟩

private theorem wire_disjoint {σ : Type} (helper : HelperStep σ) (m : ReplayState σ)
    (e : Event) (w : Wire) (clean : ∀ a ∈ w, a.src ≠ "@" ++ toString m.next) :
    wireBytes (applyEvent helper m e).lookup w = wireBytes m.lookup w := by
  induction w with
  | nil => rfl
  | cons a w ih =>
    have ha := clean a (by simp)
    have hw := ih (fun b hb => clean b (by simp [hb]))
    change spanBytes _ a ++ wireBytes _ w = spanBytes _ a ++ wireBytes _ w
    rw [hw]
    have ha' : a.src ≠ "@" ++ m.next.repr := by simpa [toString] using ha
    simp [spanBytes, applyEvent, ha']

private theorem enc_does_not_overwrite_ct (p : Profile) :
    ∀ s ∈ encOutputWire p, s.src ≠ "@14" := by
  intro s hs
  simp only [encOutputWire,atom] at hs
  split at hs <;> simp at hs
  · rcases hs with rfl | rfl <;> dsimp <;> decide
  · rcases hs with rfl | rfl | rfl <;> dsimp <;> decide

private theorem source_enc_tail (p : Profile) :
    let t := sourceTrace p .encaps
    t = ⟨t.events.take 14 ++ [finalEnc p],
      [("ct",encOutputWire p),("ss",regionWire "@14" 0 p.secBytes)],0⟩ ∧
      (t.events.take 14).length = 14 := by
  obtain ⟨l,v,g⟩ := p
  cases l <;> cases v <;> cases g <;> exact ⟨rfl,rfl⟩

/-- The bytes returned in the ciphertext output are also the complete prefix
of the SHAKE input for the returned shared secret. The suffix is the local
key derived at event 2. Earlier primitives may have arbitrary behavior. -/
theorem source_encaps_last_hash {σ : Type} (helper : HelperStep σ) (p : Profile) (h : Primitives)
    (good : ShakeContract helper p h) (oracle : σ) (lookup : ByteValuation) :
    let m : ReplayState σ := ⟨oracle,0,lookup⟩
    let t := sourceTrace p .encaps
    let before := replayEvents helper m (t.events.take 14)
    let ct := wireBytes before.lookup (encOutputWire p)
    (replayTrace helper m t).outputs = [("ct",ct),("ss",octets (h.shake p.xof
      (ct ++ region before.lookup "@2" p.seedSEBytes p.secBytes) p.secBytes))] := by
  dsimp only
  generalize em : (ReplayState.mk oracle 0 lookup) = m
  generalize et : sourceTrace p .encaps = t
  have ⟨tail,hlen⟩ := source_enc_tail p
  simp only [et] at tail hlen
  let earlier := t.events.take 14
  let before := replayEvents helper m earlier
  have hn : before.next = 14 := by simpa [before, em.symm, replay_next,earlier] using hlen
  let cw := encOutputWire p
  change (replayTrace helper m t).outputs = [("ct",wireBytes before.lookup cw), ("ss",octets
    (h.shake p.xof (wireBytes before.lookup cw ++ region before.lookup "@2" p.seedSEBytes p.secBytes)
      p.secBytes))]
  rw [show t = ⟨earlier ++ [finalEnc p],[("ct",cw),("ss",regionWire "@14" 0 p.secBytes)],0⟩ from tail]
  let after := applyEvent helper before (finalEnc p)
  have hstep : replayEvents helper m (earlier ++ [finalEnc p]) = after := by
    simp [replayEvents,before,after]
  simp only [replayTrace,List.map_cons,List.map_nil,hstep]
  have clean : ∀ a ∈ cw, a.src ≠ "@" ++ toString before.next := by
    rw [hn]; exact enc_does_not_overwrite_ct p
  rw [wire_disjoint helper before (finalEnc p) cw clean]
  have hregion : wireBytes after.lookup (regionWire "@14" 0 p.secBytes) =
      region after.lookup "@14" 0 p.secBytes := by simp [wireBytes,regionWire,region]
  rw [hregion]
  change [("ct",wireBytes before.lookup cw),("ss",region after.lookup "@14" 0 p.secBytes)] = _
  have hout := resultRegion helper before (finalEnc p) "@14" (by rw [hn]; rfl) (by decide)
  change region after.lookup "@14" 0 p.secBytes = _ at hout
  rw [hout]
  simp only [finalEnc,List.map_cons,List.map_nil,argValue,wireBytes,List.flatMap_append,
    regionWire,List.flatMap_cons,List.flatMap_nil,List.append_nil]
  rw [good]
  rfl

/-- The same output observation on the annotated caller trace. -/
theorem replay_enc_final {σ : Type} (helper : HelperStep σ) (p : Profile) (h : Primitives)
    (good : ShakeContract helper p h) (oracle : σ) (lookup : ByteValuation)
    (pk : Bytes p.pkBytes) (e : EncCoins p) :
    let m : ReplayState σ := ⟨oracle,0,lookup⟩
    let t := encTrace p fipsPrimitives pk e
    let before := replayEvents helper m (t.events.take 14)
    let ct := wireBytes before.lookup (encOutputWire p)
    (replayTrace helper m t).outputs = [("ct",ct),("ss",octets (h.shake p.xof
      (ct ++ region before.lookup "@2" p.seedSEBytes p.secBytes) p.secBytes))] := by
  rw [source_encaps p pk e]
  exact source_encaps_last_hash helper p h good oracle lookup

end Frodo.KEM.Caller

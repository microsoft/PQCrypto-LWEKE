import CRef_to_Lean.KeygenReplay
import CRef_to_Lean.CallerReplay

/-! Raw helper replies for the concrete 15-event encapsulation trace. -/
namespace Frodo.KEM.Caller

def pkRaw (p : Profile) (f : ByteValuation) := wireBytes f (atom "pk" 0 p.pkBytes)

/-- These clauses follow events 0–13. The shared-secret hash at event 14 is
handled by replaying the actual event against its SHAKE contract. -/
structure EncapCallContracts (p : Profile) (h : Primitives) (e : EncCoins p)
    (f : ByteValuation) : Prop where
  hash : resultBytes f 0 p.secBytes = octets (h.shake p.xof (pkRaw p f) p.secBytes)
  entropy : resultBytes f 1 (p.secBytes+p.saltBytes) = octets e.msg ++ octets e.salt
  material : resultBytes f 2 (p.seedSEBytes+p.secBytes) = octets (h.shake p.xof
    (resultBytes f 0 p.secBytes ++ resultBytes f 1 (p.secBytes+p.saltBytes)) (p.seedSEBytes+p.secBytes))
  noise : resultBytes f 3 (2*(2*(8*p.n)+64)) = octets (h.shake p.xof
    (0x96 :: (resultBytes f 2 (p.seedSEBytes+p.secBytes)).take p.seedSEBytes) (2*(2*(8*p.n)+64)))
  sampleS : ∀ r : Bytes (2*(2*(8*p.n)+64)), resultBytes f 3 (2*(2*(8*p.n)+64)) = octets r →
    matrixBytes (resultBytes f 4 (2*(8*p.n))) (sampleMatrix p r 0 p.d 8 p.n)
  sampleE : ∀ r : Bytes (2*(2*(8*p.n)+64)), resultBytes f 3 (2*(2*(8*p.n)+64)) = octets r →
    matrixBytes (resultBytes f 5 (2*(8*p.n))) (sampleMatrix p r (8*p.n) p.d 8 p.n)
  multiplyA : ∀ (s e' : Matrix p.d 8 p.n) (seed : Bytes 16),
    matrixBytes (resultBytes f 4 (2*(8*p.n))) s → matrixBytes (resultBytes f 5 (2*(8*p.n))) e' →
    (pkRaw p f).take 16 = octets seed →
    matrixBytes (resultBytes f 6 (2*(8*p.n))) (add (mul s (gen p h seed)) e')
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

private theorem atom_value (f : ByteValuation) (name : String) (off n : Nat) :
    wireBytes f (atom name off n) = region f name off n := by
  cases n <;> simp [atom,wireBytes,region,spanBytes]

private theorem split_result (f : ByteValuation) (j m n : Nat) :
    (resultBytes f j (m+n)).drop m = region f ("@" ++ toString j) m n := by
  simp only [resultBytes,atom_value,region,spanBytes, ← List.map_drop]
  congr 1
  rw [← List.range'_append_1 (s:=0) (m:=m) (n:=n)]
  simp

private theorem rawOutput {p : Profile} {h : Primitives} {e : EncCoins p} {f : ByteValuation}
    (pk : Bytes p.pkBytes) (readPK : pkRaw p f = octets pk) (hc : EncapCallContracts p h e f) :
    let out := encaps h (parsePublic p pk) e
    let parts := derive p h (publicHash h (parsePublic p pk)) e.msg e.salt
    wireBytes f (encOutputWire p) = octets (cipherBytes out.1) ∧
    region f "@2" p.seedSEBytes p.secBytes = octets parts.2 := by
  let pub := parsePublic p pk
  let hash := publicHash h pub
  let parts := derive p h hash e.msg e.salt
  let body := encrypt h pub e.msg parts.1
  let material := h.shake p.xof (octets hash ++ octets e.msg ++ octets e.salt) (p.seedSEBytes+p.secBytes)
  have ph : resultBytes f 0 p.secBytes = octets hash := by simp [hc.hash, readPK, hash, pub, publicHash]
  have mat : resultBytes f 2 (p.seedSEBytes+p.secBytes) = octets parts.1 ++ octets parts.2 := by
    rw [hc.material, ph, hc.entropy, ← List.append_assoc]
    exact octets_split material
  let random := h.shake p.xof (0x96 :: octets parts.1) (2*(2*(8*p.n)+64))
  have noise : resultBytes f 3 (2*(2*(8*p.n)+64)) = octets random := by rw [hc.noise, mat,take_octets]
  have st := hc.sampleS random noise
  have ep := hc.sampleE random noise
  have epp := hc.sampleE2 random noise
  have kp := raw_public p pk
  rw [← readPK] at kp
  have bp := hc.multiplyA _ _ _ st ep kp.1
  have packedB : resultBytes f 7 (p.packedBytes 8 p.n) = octets body.c1 := hc.packB _ bp
  have b := hc.unpackB _ kp.2
  have v := hc.multiplyB _ _ _ b st epp
  have encoded := hc.encode e.msg (by rw [hc.entropy,take_octets])
  have c := hc.add _ _ v encoded
  have packedC : resultBytes f 13 (p.packedBytes 8 8) = octets body.c2 := hc.packC _ c
  have salt : region f "@1" p.secBytes p.saltBytes = octets e.salt := by
    apply (split_result f 1 p.secBytes p.saltBytes).symm.trans
    rw [hc.entropy]
    exact List.drop_left' (by simp)
  have k : region f "@2" p.seedSEBytes p.secBytes = octets parts.2 := by
    apply (split_result f 2 p.seedSEBytes p.secBytes).symm.trans
    rw [mat]
    exact List.drop_left' (by simp)
  constructor
  · change wireBytes f (encOutputWire p) = octets ((body.c1.append body.c2).append e.salt)
    simp only [encOutputWire,wireBytes,List.flatMap_append,List.flatMap_cons,List.flatMap_nil,List.append_nil,octets_cat]
    change (region f "@7" 0 (p.packedBytes 8 p.n) ++ region f "@13" 0 (p.packedBytes 8 8)) ++
      wireBytes f (atom "@1" p.secBytes p.saltBytes) = _
    have seven : region f "@7" 0 (p.packedBytes 8 p.n) = octets body.c1 :=
      (atom_value f ("@" ++ toString 7) 0 _).symm.trans packedB
    have thirteen : region f "@13" 0 (p.packedBytes 8 8) = octets body.c2 :=
      (atom_value f ("@" ++ toString 13) 0 _).symm.trans packedC
    rw [seven,thirteen,atom_value,salt]
  · exact k

private theorem pkLabel (i : Nat) : "pk" ≠ "@" ++ toString i := by
  intro hs
  have h := congrArg (fun s => s.toList.head?) hs
  simp [String.toList_append] at h

private theorem pk_unchanged {σ : Type} (step : HelperStep σ) (s : ReplayState σ)
    (events : List Event) (i : Nat) :
    (replayEvents step s events).lookup "pk" i = s.lookup "pk" i := by
  induction events generalizing s with
  | nil => rfl
  | cons e es ih =>
    change (replayEvents step (applyEvent step s e) es).lookup "pk" i = _
    rw [ih]
    have hpk : "pk" ≠ "@" ++ s.next.repr := by simpa [toString] using pkLabel s.next
    simp [applyEvent, hpk]

private theorem pkRaw_unchanged {σ : Type} (step : HelperStep σ) (s : ReplayState σ)
    (events : List Event) (p : Profile) :
    pkRaw p (replayEvents step s events).lookup = pkRaw p s.lookup := by
  simp [pkRaw, atom_value, region, spanBytes, pk_unchanged]

/-- Every output byte of the actual encapsulation replay under the fourteen
local helper replies and the contract of the final SHAKE. -/
theorem encaps_replay_of_call_contracts {σ : Type} (step : HelperStep σ) (oracle : σ)
    (lookup : ByteValuation) (p : Profile) (h : Primitives) (pk : Bytes p.pkBytes) (e : EncCoins p)
    (good : ShakeContract step p h)
    (readPK : pkRaw p lookup = octets pk)
    (hc : let t := encTrace p fipsPrimitives pk e
          EncapCallContracts p h e (replayEvents step ⟨oracle,0,lookup⟩ (t.events.take 14)).lookup) :
    (replayTrace step ⟨oracle,0,lookup⟩ (encTrace p fipsPrimitives pk e)).outputs =
      [("ct",octets (encapsBytes p h pk e).1),("ss",octets (encapsBytes p h pk e).2)] := by
  have final := replay_enc_final step p h good oracle lookup pk e
  let t := encTrace p fipsPrimitives pk e
  have beforePK := (pkRaw_unchanged step ⟨oracle,0,lookup⟩ (t.events.take 14) p).trans readPK
  dsimp only at final hc
  rw [final, (rawOutput pk beforePK hc).1, (rawOutput pk beforePK hc).2]
  rfl

end Frodo.KEM.Caller

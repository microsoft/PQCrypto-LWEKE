import CRef_to_Lean.KeygenReplay
import CRef_to_Lean.RawSelection

namespace Frodo.KEM.Caller
open Frodo.Selection

/-- Decode the physical 16-bit words used by a C comparison, including all
unreduced bits. The caller supplies the actual rectangular memory layout. -/
def physicalWords (r c : Nat) (b : List UInt8) : Matrix 16 r c := fun i j =>
  let pos := 2*(i.val*c+j.val)
  BitVec.ofNat 16 ((b[pos]?.getD 0).toNat + 256*(b[pos+1]?.getD 0).toNat)

private theorem physical_exact {r c : Nat} {bs : List UInt8} {m : Matrix 16 r c}
    (rep : matrixBytes bs m) : physicalWords r c bs = m := by
  funext i j
  exact rep.2 i j

private theorem d_le (p : Profile) : p.d ≤ 16 := by
  obtain ⟨l,v,g⟩ := p
  cases l <;> simp [Profile.d]

private theorem physical_reduced {p : Profile} {r c : Nat} {bs : List UInt8} {m : Matrix p.d r c}
    (rep : matrixBytes bs m) : Frodo.DotProduct.narrow p.d (physicalWords r c bs) = m := by
  funext i j
  unfold DotProduct.narrow physicalWords
  rw [BitVec.setWidth_ofNat_of_le (d_le p)]
  exact rep.2 i j

private theorem narrow_wide (p : Profile) {r c : Nat} (c0 : Matrix p.d r c) :
    DotProduct.narrow p.d (widenWords c0) = c0 := by
  funext i j
  simp only [DotProduct.narrow, widenWords, BitVec.setWidth_setWidth_of_le _ (d_le p),
    BitVec.setWidth_eq]

private theorem norm_wide (p : Profile) {r c : Nat} (c0 : Matrix p.d r c) :
    maskWords p (widenWords c0) = widenWords c0 := by
  rw [maskWords_eq, narrow_wide]

/-- The exact byte returned by OR-ing the two C comparison masks. A pair of
distinguishable one-byte keys recovers the selector from the existing theorem
for the reference selection routine. -/
private theorem raw_mask_value (p : Profile) (body : CipherBody p) (bp : Matrix 16 8 p.n)
    (cc : Matrix p.d 8 8) :
    (verify (rawPairs (widenWords (unpack p 8 p.n body.c1)) (maskWords p bp)) |||
     verify (rawPairs (widenWords (unpack p 8 8 body.c2)) (widenWords cc))) =
    if (⟨pack p (DotProduct.narrow p.d bp),pack p cc⟩ : CipherBody p) = body
    then 0 else 255 := by
  let a := rawPairs (widenWords (unpack p 8 p.n body.c1)) (maskWords p bp)
  let b := rawPairs (widenWords (unpack p 8 8 body.c2)) (widenWords cc)
  have range : (verify a ||| verify b) = 0 ∨ (verify a ||| verify b) = 255 := by
    rw [verify_eq, verify_eq]
    cases agrees a <;> cases agrees b <;> decide
  have h := raw_reference_selection p body bp (widenWords cc) (norm_wide p cc) [(0,255)]
  rw [narrow_wide] at h
  change selectKey (verify a ||| verify b) [(0,255)] = _ at h
  change (verify a ||| verify b) = _
  split <;> rename_i accept
  · rw [if_pos accept] at h
    rcases range with hz|hn
    · exact hz
    · rw [hn] at h
      exact False.elim ((by decide : selectKey 255 [(0,255)] ≠ [(0,255)].map Prod.fst) h)
  · rw [if_neg accept] at h
    rcases range with hz|hn
    · rw [hz] at h
      exact False.elim ((by decide : selectKey 0 [(0,255)] ≠ [(0,255)].map Prod.snd) h)
    · exact hn

/-- Contracts at slots 15–20 over the actual memory windows of the extracted
caller. The normalized array and both comparison input arrays are read at
their physical width. Separate select and SHAKE calls consume the outputs of
the immediately preceding mask and select operations. -/
structure DecapTail (p : Profile) (h : Primitives) (ct : Bytes p.ctBytes)
    (sk : Bytes p.skBytes) (f : ByteValuation) : Prop where
  reduce : matrixBytes (resultBytes f 15 (2*(8*p.n)))
    (maskWords p (physicalWords 8 p.n (resultBytes f 9 (2*(8*p.n)))))
  first : resultBytes f 16 1 = [UInt8.ofBitVec (verify (rawPairs
    (physicalWords 8 p.n (resultBytes f 0 (2*(8*p.n))))
    (physicalWords 8 p.n (resultBytes f 15 (2*(8*p.n))))))]
  second : resultBytes f 17 1 = [UInt8.ofBitVec (verify (rawPairs
    (physicalWords 8 8 (resultBytes f 1 128)) (physicalWords 8 8 (resultBytes f 14 128))))]
  combine : ∀ a b : BitVec 8, resultBytes f 16 1 = [UInt8.ofBitVec a] →
    resultBytes f 17 1 = [UInt8.ofBitVec b] →
    resultBytes f 18 1 = [UInt8.ofBitVec (a ||| b)]
  select : ∀ m : UInt8, resultBytes f 18 1 = [m] → m = 0 ∨ m = 255 →
    resultBytes f 19 p.secBytes = (if m = 0 then
      (resultBytes f 5 (p.seedSEBytes+p.secBytes)).drop p.seedSEBytes else (octets sk).take p.secBytes)
  finalHash : resultBytes f 20 p.secBytes =
    octets (h.shake p.xof (octets ct ++ resultBytes f 19 p.secBytes) p.secBytes)

/-- For arbitrary raw replies and received keys, the complete six-event
selection suffix recovers the paper's decision and hashes the exact incoming
ciphertext with the selected key. The first regenerated matrix may contain
either representative of every residue when d=15. -/
theorem decap_tail_result {p : Profile} {h : Primitives} {ct : Bytes p.ctBytes}
    {sk : Bytes p.skBytes} {f : ByteValuation} (tail : DecapTail p h ct sk f)
    {bp : Matrix p.d 8 p.n} {cc : Matrix p.d 8 8} {k : Bytes p.secBytes}
    (bp9 : matrixBytes (resultBytes f 9 (2*(8*p.n))) bp)
    (cc14 : matrixBytes (resultBytes f 14 128) (widenWords cc))
    (bp0 : matrixBytes (resultBytes f 0 (2*(8*p.n))) (widenWords (unpack p 8 p.n (parseCipher p ct).body.c1)))
    (cc1 : matrixBytes (resultBytes f 1 128) (widenWords (unpack p 8 8 (parseCipher p ct).body.c2)))
    (kg : (resultBytes f 5 (p.seedSEBytes+p.secBytes)).drop p.seedSEBytes = octets k) :
    resultBytes f 20 p.secBytes = octets (h.shake p.xof (octets ct ++ octets
      (if (⟨pack p bp,pack p cc⟩ : CipherBody p) = (parseCipher p ct).body then k else (parseSecret p sk).s))
      p.secBytes) := by
  have mask := tail.combine _ _ tail.first tail.second
  rw [physical_exact bp0, physical_exact tail.reduce, physical_exact cc1, physical_exact cc14] at mask
  rw [raw_mask_value, physical_reduced bp9] at mask
  rw [tail.finalHash]
  split <;> rename_i accept
  · rw [if_pos accept] at mask
    have hz := tail.select 0 mask (Or.inl rfl)
    rw [if_pos rfl,kg] at hz
    rw [hz]
  · rw [if_neg accept] at mask
    have hn := tail.select 255 mask (Or.inr rfl)
    rw [if_neg (by decide), (raw_secret p sk).1] at hn
    rw [hn]

end Frodo.KEM.Caller

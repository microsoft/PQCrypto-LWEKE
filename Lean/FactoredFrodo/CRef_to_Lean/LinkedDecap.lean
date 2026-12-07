import CRef_to_Lean.DecapRaw

namespace Frodo.KEM

/-- The predicate at the C cut immediately after the final matrix add. The
first recomputed word may be any uint16_t representative of its residue.
The other three operands are exactly the arrays passed to the comparisons. -/
def rawTailAccepts (p : Profile) (bp bbp : Matrix 16 8 p.n)
    (c cc : Matrix 16 8 8) : Prop :=
  (∀ i j, (bp i j).toNat = (bbp i j).toNat % (2^p.d)) ∧
  (∀ i j, c i j = cc i j)

private theorem width_bound (p : Profile) : p.d ≤ 16 := by
  obtain ⟨l, v, g⟩ := p
  cases l <;> simp [Profile.d]

private theorem widened_nat (p : Profile) (a : BitVec p.d) :
    (a.setWidth 16).toNat = a.toNat := by
  rw [BitVec.toNat_setWidth, Nat.mod_eq_of_lt]
  exact Nat.lt_of_lt_of_le a.isLt (Nat.pow_le_pow_right (by decide) (width_bound p))

/-- The C predicate with the exact operands supplied by unpack and the last
matrix add is equivalent to the paper's byte-string comparison. -/
theorem rawTailAccepts_iff_packed (p : Profile) (body : CipherBody p)
    (bbp : Matrix 16 8 p.n) (cc : Matrix p.d 8 8) :
    rawTailAccepts p (widenWords (unpack p 8 p.n body.c1)) bbp
      (widenWords (unpack p 8 8 body.c2)) (widenWords cc) ↔
    (⟨pack p (Frodo.DotProduct.narrow p.d bbp), pack p cc⟩ : CipherBody p) = body := by
  constructor
  · intro ⟨first, second⟩
    have eq₁ : unpack p 8 p.n body.c1 = Frodo.DotProduct.narrow p.d bbp := by
      funext i j
      apply BitVec.eq_of_toNat_eq
      rw [show (Frodo.DotProduct.narrow p.d bbp i j).toNat = (bbp i j).toNat % 2^p.d from BitVec.toNat_setWidth ..]
      simpa only [widenWords, widened_nat] using first i j
    have eq₂ : unpack p 8 8 body.c2 = cc := by
      funext i j
      apply BitVec.eq_of_toNat_eq
      simpa only [widenWords, widened_nat] using congrArg BitVec.toNat (second i j)
    rw [← eq₁, ← eq₂, pack_unpack p (packed_aligned p).2.1, pack_unpack p (packed_aligned p).2.2]
  · rintro rfl
    simp only [rawTailAccepts, unpack_pack, widenWords, widened_nat, implies_true, and_true]
    intro i j
    exact BitVec.toNat_setWidth ..

end Frodo.KEM

namespace Frodo.KEM.Caller

/-- The whole string observed at the C final SHAKE call. The five buffers
read here are the entries still live immediately after the final matrix add. -/
noncomputable def linkedTailInput (p : Profile) (ct : Bytes p.ctBytes)
    (sk : Bytes p.skBytes) (f : ByteValuation) : List UInt8 := by
  classical
  let accept := rawTailAccepts p
    (physicalWords 8 p.n (resultBytes f 0 (2*(8*p.n))))
    (physicalWords 8 p.n (resultBytes f 9 (2*(8*p.n))))
    (physicalWords 8 8 (resultBytes f 1 128))
    (physicalWords 8 8 (resultBytes f 14 128))
  exact octets ct ++ (if accept then
    (resultBytes f 5 (p.seedSEBytes+p.secBytes)).drop p.seedSEBytes else
    (octets sk).take p.secBytes)

private theorem words_at_width {r c : Nat} {bs : List UInt8} {m : Matrix 16 r c}
    (rep : matrixBytes bs m) : physicalWords r c bs = m := by
  funext i j
  exact rep.2 i j

private theorem words_at_modulus {p : Profile} {r c : Nat} {bs : List UInt8}
    {m : Matrix p.d r c} (rep : matrixBytes bs m) :
    DotProduct.narrow p.d (physicalWords r c bs) = m := by
  funext i j
  unfold DotProduct.narrow physicalWords
  rw [BitVec.setWidth_ofNat_of_le (width_bound p)]
  exact rep.2 i j

/-- The C suffix's byte-level result, composed with the earlier prefix
contracts and the specified XOF, is Algorithm 10 on arbitrary serialized
inputs. This statement has no per-operation hypotheses for the suffix. -/
theorem linkedTailHash_eq_decapsBytes {p : Profile} {h : Primitives} {ct : Bytes p.ctBytes}
    {sk : Bytes p.skBytes} {f : ByteValuation} (pref : DecapPrefix p h ct sk f) :
    h.shake p.xof (linkedTailInput p ct sk f) p.secBytes = decapsBytes p h sk ct := by
  classical
  obtain ⟨bp, cc, hb, hc, hk, he⟩ := decap_prefix_result pref
  unfold linkedTailInput
  rw [words_at_width pref.unpackFirst, words_at_width pref.unpackSecond, words_at_width hc]
  simp only [rawTailAccepts_iff_packed, words_at_modulus hb, he, hk, (raw_secret p sk).1]
  simp only [decapsBytes, decaps, finish, cipherBytes_parseCipher]
  split <;> simp_all

end Frodo.KEM.Caller

import CRef_to_Lean.WordRepresentation
import CRef_to_Lean.KeygenReplay

namespace Frodo.KEM

/-- Projection used by the C harness at the beginning of the secret-matrix
slice. The bytes are the arbitrary noise stream already written by SHAKE. -/
def sampledSecretWord (p : Profile) (r : Bytes (4*(p.n*8))) (w : Nat) : BitVec 16 :=
  BitVec.ofInt 16 (sample p (BitVec.ofNat 16 (read16 r w)))

private theorem rowMajor_lt (p : Profile) (i : Fin 8) (j : Fin p.n) :
    i.val * p.n + j.val < 8 * p.n := by
  have h : i.val * p.n + j.val < (i.val + 1) * p.n := by
    rw [Nat.add_mul, Nat.one_mul]
    exact Nat.add_lt_add_left j.isLt _
  exact Nat.lt_of_lt_of_le h (Nat.mul_le_mul_right p.n i.isLt)

/-- The pointwise wire property checked by linked-noise-c determines the
whole parsed matrix, for arbitrary contents of every other secret-key field. -/
theorem secret_matrix_of_linked_bytes (p : Profile) (r : Bytes (4*(p.n*8)))
    (sk : Bytes p.skBytes)
    (wire : ∀ w : Fin (8 * p.n),
      let off := p.secBytes + p.pkBytes + 2*w.val
      let x := (sampledSecretWord p r w.val).toNat
      ((sk[off]?.getD 0).toNat, (sk[off+1]?.getD 0).toNat) = (x % 256, x / 256)) :
    (parseSecret p sk).st = sampleMatrix p r 0 16 8 p.n := by
  funext i j
  let w := i.val*p.n+j.val
  have hw := wire ⟨w, rowMajor_lt p i j⟩
  let x := (sampledSecretWord p r w).toNat
  let off := p.secBytes + p.pkBytes + 2*w
  change ((sk[off]?.getD 0).toNat, (sk[off+1]?.getD 0).toNat) = (x % 256, x / 256) at hw
  have lo := congrArg Prod.fst hw
  have hi := congrArg Prod.snd hw
  dsimp only at lo hi
  rw [decap_sk_word_at]
  change BitVec.ofNat 16 ((sk[off]?.getD 0).toNat + 256 * (sk[off+1]?.getD 0).toNat) = _
  rw [lo, hi, Nat.mod_add_div]
  change BitVec.ofNat 16 (sampledSecretWord p r w).toNat = _
  rw [BitVec.ofNat_toNat]
  simp [sampledSecretWord, sampleMatrix, w]
/-- At the sampler return, the per-byte view of the C word postcondition
supplies precisely key generation's stored-ST helper representation. -/
theorem sampleS_of_linked_words (p : Profile) (r : Bytes (4*(p.n*8)))
    (out : Bytes (2*(8*p.n)))
    (byteView : ∀ j : Fin (2*(8*p.n)), out[j.val] = UInt8.ofNat
      ((sampledSecretWord p r (j.val/2)).toNat / 256^(j.val%2))) :
    out = Caller.storedST p (sampleMatrix p r 0 16 8 p.n) := by
  apply Vector.ext
  intro j hj
  rw [byteView ⟨j,hj⟩]
  have hn : 0 < p.n := by obtain ⟨l,v,g⟩ := p; cases l <;> simp [Profile.n]
  have hw : j/2 < 8*p.n := by omega
  have hr : j/2/p.n < 8 := (Nat.div_lt_iff_lt_mul hn).2 hw
  have hc : j/2%p.n < p.n := Nat.mod_lt _ hn
  have reconstruct : j/2/p.n*p.n + j/2%p.n = j/2 := by
    simpa [Nat.mul_comm, Nat.add_comm] using (Nat.mod_add_div (j/2) p.n)
  simp [Caller.storedST, Vector.getElem_ofFn, hr, hc, sampleMatrix, sampledSecretWord, reconstruct]
end Frodo.KEM

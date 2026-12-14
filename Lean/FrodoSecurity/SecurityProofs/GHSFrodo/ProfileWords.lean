import SecurityProofs.GHSFrodo.Profile
import SecurityProofs.Correctness.WorstMessage

/-! # From IETF expansion buffers to the five Frodo noise matrices

The reindexing is a bijection before sampling. In particular it respects
the transposed storage of S and the little-endian word order. -/
namespace Frodo.Security.GHSFrodo
open Frodo.Algebraic Spreadness AdaptiveNoise SampleBudget HonestBytes
open Frodo.KEM (Profile)
open WorstMessage (Buffer draw)
open scoped ENNReal
noncomputable section

private local instance ringEltCommRing (l : Level) : CommRing (RingElt l) :=
  Fin.instCommRing (2 ^ width l)

def wordSample (p : Profile) (x : Fin 65536) : Residue (matrixWidth p) :=
  (Ietf.Sample p (BitVec.ofFin x) : RingElt (SamplerLaw.level p))

private def serialized (n : ℕ) : (Fin n → Fin 65536) ≃ Ietf.Bytes (2*n) :=
  (SHAKEMatrix.packEquiv n).trans (SeededEncryption.bytesEquiv (2*n))

private def slotted (p : Profile) (d : Domain) : Buffer p d ≃ (slots p.n d → Fin 65536) :=
  (serialized _).symm.trans ((wordIndex p.n d).symm.arrowCongr (Equiv.refl _))

private theorem wordSample_slotted (p : Profile) (d : Domain) (buf : Buffer p d)
    (s : slots p.n d) :
    wordSample p (slotted p d buf s) = (readSlots p d buf s : RingElt (SamplerLaw.level p)) := by
  let n := Fintype.card (slots p.n d)
  let j := wordIndex p.n d s
  obtain ⟨v, rfl⟩ := (serialized n).surjective buf
  change wordSample p (((serialized n).symm (serialized n v)) j) = _
  rw [Equiv.symm_apply_apply]
  change _ = (Ietf.Sample p (BitVec.ofNat 16 (Ietf.read16
    (SeededEncryption.bytesEquiv (2*n) (SHAKEMatrix.pack v)) j.val)) : RingElt (SamplerLaw.level p))
  rw [SHAKEMatrix.read_pack]
  have hw : BitVec.ofNat 16 (v j).val = BitVec.ofFin (v j) :=
    BitVec.eq_of_toNat_eq (by simp)
  rw [hw]
  rfl

private def keyFields (n : ℕ) : (KeySlot n → Fin 65536) ≃ KeyCoins (Fin 65536) n where
  toFun v i := (fun j => v (keyS j i), fun j => v (keyE j i))
  invFun k
    | .inl (j,i) => (k i).1 j
    | .inr (j,i) => (k i).2 j
  left_inv _ := by funext t; rcases t with ⟨j,i⟩ | ⟨j,i⟩ <;> rfl
  right_inv _ := rfl

private def encFields (n : ℕ) : (EncSlot n → Fin 65536) ≃ Coins (Fin 65536) n where
  toFun v i := (fun j => v (encS' i j), fun j => v (encE' i j), fun j => v (encE'' i j))
  invFun e
    | .inl (i,j) => (e i).1 j
    | .inr (.inl (i,j)) => (e i).2.1 j
    | .inr (.inr (i,j)) => (e i).2.2 j
  left_inv _ := by funext t; rcases t with ⟨i,j⟩ | ⟨i,j⟩ | ⟨i,j⟩ <;> rfl
  right_inv _ := rfl

def keyWords (p : Profile) : Buffer p .key ≃ KeyCoins (Fin 65536) p.n :=
  (slotted p .key).trans (keyFields p.n)

def encWords (p : Profile) : Buffer p .enc ≃ Coins (Fin 65536) p.n :=
  (slotted p .enc).trans (encFields p.n)

theorem wordSample_keyS (p : Profile) (k : Buffer p .key) (i : Fin 8) (j : Fin p.n) :
    wordSample p ((keyWords p k i).1 j) =
      (readSlots p .key k (keyS j i) : RingElt (SamplerLaw.level p)) :=
  wordSample_slotted p .key k (keyS j i)

theorem wordSample_keyE (p : Profile) (k : Buffer p .key) (i : Fin 8) (j : Fin p.n) :
    wordSample p ((keyWords p k i).2 j) =
      (readSlots p .key k (keyE j i) : RingElt (SamplerLaw.level p)) :=
  wordSample_slotted p .key k (keyE j i)

theorem wordSample_encS (p : Profile) (e : Buffer p .enc) (i : Fin 8) (j : Fin p.n) :
    wordSample p ((encWords p e i).1 j) =
      (readSlots p .enc e (encS' i j) : RingElt (SamplerLaw.level p)) :=
  wordSample_slotted p .enc e (encS' i j)

theorem wordSample_encE (p : Profile) (e : Buffer p .enc) (i : Fin 8) (j : Fin p.n) :
    wordSample p ((encWords p e i).2.1 j) =
      (readSlots p .enc e (encE' i j) : RingElt (SamplerLaw.level p)) :=
  wordSample_slotted p .enc e (encE' i j)

theorem wordSample_encE2 (p : Profile) (e : Buffer p .enc) (i j : Fin 8) :
    wordSample p ((encWords p e i).2.2 j) =
      (readSlots p .enc e (encE'' i j) : RingElt (SamplerLaw.level p)) :=
  wordSample_slotted p .enc e (encE'' i j)

theorem draw_keyWords (p : Profile) :
    (draw p .key).map (keyWords p) = PMF.uniformOfFintype (KeyCoins (Fin 65536) p.n) := by
  rw [draw, SeededEncryption.coins, PMF.map_comp]
  exact SHAKEMatrix.flat_equiv ((SeededEncryption.bytesEquiv _).trans (keyWords p))

theorem draw_encWords (p : Profile) :
    (draw p .enc).map (encWords p) = PMF.uniformOfFintype (Coins (Fin 65536) p.n) := by
  rw [draw, SeededEncryption.coins, PMF.map_comp]
  exact SHAKEMatrix.flat_equiv ((SeededEncryption.bytesEquiv _).trans (encWords p))

theorem wordSample_law (p : Profile) :
    (PMF.uniformOfFintype (Fin 65536)).map (wordSample p) = errorLaw (SamplerLaw.level p) := by
  let cast := Int.castRingHom (RingElt (SamplerLaw.level p))
  have hc : (signedLaw p).map cast = errorLaw (SamplerLaw.level p) := FailureIntegral.noise_cast _
  rw [← hc, signedLaw, ← SamplerLaw.sample_law, SamplerLaw.uniformWord, PMF.map_comp, PMF.map_comp]
  rfl

theorem wordSample_cap (p : Profile) (x : Residue (matrixWidth p)) :
    (((PMF.uniformOfFintype (Fin 65536)).map (wordSample p)) x).toReal ≤ profileCap p := by
  rw [wordSample_law]
  have finite : ((2 : ℝ≥0∞)^cellBits (SamplerLaw.level p))⁻¹ ≠ ⊤ :=
    ENNReal.inv_ne_top.mpr (by positivity)
  simpa only [ENNReal.toReal_inv, ENNReal.toReal_pow, ENNReal.toReal_ofNat, profileCap] using
    ENNReal.toReal_mono finite (errorLaw_cap (SamplerLaw.level p) x)

end
end Frodo.Security.GHSFrodo

import SecurityProofs.GHSFrodo.Setup
import SecurityProofs.GHSFrodo.ProfileWords

/-! Exact equality of the symbol decryption experiment and the
correctness theorem for the Appendix B encoder and decoder. -/
namespace Frodo.Security.GHSFrodo
open Frodo.Algebraic HonestBytes Spreadness SampleBudget AdaptiveNoise
open Frodo.KEM (Profile)
noncomputable section

private local instance ringEltCommRing (l : Level) : CommRing (RingElt l) :=
  Fin.instCommRing (2 ^ width l)

set_option maxHeartbeats 500000
set_option maxRecDepth 4000
set_option synthInstance.maxSize 3000

def symbolEncode (p : Profile) (m : Symbols p) : Mat (matrixWidth p) 8 8 :=
  fun i j => (Decoding.ec (matrixWidth p) (symbolBits p) (m i j).val : RingElt (SamplerLaw.level p))

def symbolDecode (p : Profile) (x : Mat (matrixWidth p) 8 8) : Symbols p :=
  fun i j => Decoding.dc (matrixWidth p) (symbolBits p) (x i j).val

private theorem over_words (p : Profile) (A : WorstMessage.MatA p)
    (k : WorstMessage.Buffer p .key) (m : Symbols p) (e : WorstMessage.Buffer p .enc)
    (wordSample : ∀ p : Profile, Fin 65536 → Residue (matrixWidth p))
    (keyWords : ∀ p : Profile, WorstMessage.Buffer p .key ≃ KeyCoins (Fin 65536) p.n)
    (encWords : ∀ p : Profile, WorstMessage.Buffer p .enc ≃ Coins (Fin 65536) p.n)
    (wordSample_keyS : ∀ (i : Fin 8) (j : Fin p.n), wordSample p ((keyWords p k i).1 j) = (readSlots p .key k (keyS j i) : RingElt (SamplerLaw.level p)))
    (wordSample_keyE : ∀ (i : Fin 8) (j : Fin p.n), wordSample p ((keyWords p k i).2 j) = (readSlots p .key k (keyE j i) : RingElt (SamplerLaw.level p)))
    (wordSample_encS : ∀ (i : Fin 8) (j : Fin p.n), wordSample p ((encWords p e i).1 j) = (readSlots p .enc e (encS' i j) : RingElt (SamplerLaw.level p)))
    (wordSample_encE : ∀ (i : Fin 8) (j : Fin p.n), wordSample p ((encWords p e i).2.1 j) = (readSlots p .enc e (encE' i j) : RingElt (SamplerLaw.level p)))
    (wordSample_encE2 : ∀ (i j : Fin 8), wordSample p ((encWords p e i).2.2 j) = (readSlots p .enc e (encE'' i j) : RingElt (SamplerLaw.level p))) :
    let P := scheme p.n (wordSample p) (symbolEncode p) (symbolDecode p)
    let pair := keyPair (wordSample p) A (keyWords p k)
    P.dec pair.2 (P.enc pair.1 m (encWords p e)) =
      some (WorstMessage.recover p (WorstMessage.material p A k) m e) := by
  dsimp only [scheme, STU.Base.enc, STU.Base.dec]
  rw [cipher_formula]
  dsimp only
  rw [keyPair_matrix]
  simp only [keyPair, Function.comp_def, wordSample_keyS, wordSample_keyE,
    wordSample_encS, wordSample_encE, wordSample_encE2]
  rfl

/-- This identity holds for every public matrix and every pair of buffers.
It does not require a distributional assumption on the buffers. -/
theorem round_recover (p : Profile) (A : WorstMessage.MatA p)
    (k : WorstMessage.Buffer p .key) (m : Symbols p) (e : WorstMessage.Buffer p .enc) :
    let P := scheme p.n (wordSample p) (symbolEncode p) (symbolDecode p)
    let pair := keyPair (wordSample p) A (keyWords p k)
    P.dec pair.2 (P.enc pair.1 m (encWords p e)) =
      some (WorstMessage.recover p (WorstMessage.material p A k) m e) :=
  over_words p A k m e wordSample keyWords encWords (wordSample_keyS p k) (wordSample_keyE p k)
    (wordSample_encS p e) (wordSample_encE p e) (wordSample_encE2 p e)

end
end Frodo.Security.GHSFrodo

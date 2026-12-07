import SecurityProofs.Correctness.SamplerLaw
import CRef_to_Lean.LinkedNoiseSource

/-! Distribution of the 16-bit word written by the extracted scalar noise loop
when its input is one independent uniform 16-bit word. -/
namespace Frodo.Security.CNoiseLaw
open Frodo KEM SamplerLaw Spreadness

theorem source_word_law (p : Profile) :
    uniformWord.map (NoiseC.Source.word p) =
      (tableLaw (SamplerLaw.level p)).map (fun i => BitVec.ofInt 16 (signed (SamplerLaw.level p) i)) := by
  have h : NoiseC.Source.word p = (BitVec.ofInt 16) ∘ Ietf.Sample p :=
    funext (NoiseC.Source.source_word_spec p)
  rw [h, ← PMF.map_comp, sample_law, PMF.map_comp]
  rfl

end Frodo.Security.CNoiseLaw

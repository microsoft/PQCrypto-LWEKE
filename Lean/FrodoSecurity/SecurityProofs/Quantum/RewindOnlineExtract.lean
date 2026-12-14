import SecurityProofs.Quantum.RewindControl

/-! The first-match extractor is an online public control. At each retained
history it uses only the tags of slots already issued on that history. -/
namespace Frodo.Security.QuantumPuncture.Rewind.Online
open QuantumChallengeCell
open Rewind.Frame (Address Target publicCoherent)
open Public (Encrypt)
open Serial (Basis)
open scoped Classical
noncomputable section
attribute [local instance 2000] Classical.typeDecidableEq
set_option linter.unusedSectionVars false
set_option maxRecDepth 5000
set_option maxHeartbeats 250000
variable {H E J PK M S R C K : Type} [Fintype H] [Fintype E] [Fintype J] [Fintype PK]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [Fintype R] [Nonempty R]
  [Fintype C] [Fintype K] [Nonempty K] [LinearOrder (Address PK M S)]

private theorem extract_at (enc : Encrypt PK M R C) (ts : J → Target C PK S)
    (h : H → Log J) (t : H → Target C PK S)
    (out : H → Option (Address PK M S) → Equiv.Perm E)
    (v : State (Basis (H × E) PK M S R)) (a : H) (e : E) (d : DB (Address PK M S) R) :
    publicCoherent enc ts (issued h) t out v ((a,e),d) =
      v ((a,(if t a ∉ (slots (h a)).map ts
        then out a (QuantumExtract.extraction (QuantumExtract.fiber (Frame.tag enc) (t a)) d)
        else Equiv.refl E).symm e),d) := rfl

/-- The history and the compressed database are retained. Only the
response register changes, with the identity action on blocked requests. -/
def Control.extract (enc : Encrypt PK M R C) (pk : J → PK) (h : H → Log J)
    (t : H → Target C PK S) (out : H → Option (Address PK M S) → Equiv.Perm E) :
    Control (S:=S) (H × E) K enc pk (fun he => h he.1) where
  apply := fun u => publicCoherent enc (labels pk u) (issued h) t out
  local_data := by
    intro u u' l v onLog same
    ext ⟨⟨a,e⟩,d⟩
    rw [extract_at,extract_at]
    by_cases eq : h a = l
    · have tags : (slots (h a)).map (labels pk u) = (slots (h a)).map (labels pk u') := by
        rw [eq]
        apply List.map_congr_left
        intro j hj
        simp only [labels,same j hj]
      rw [tags]
    · exact (onLog (a,_) d eq).trans (onLog (a,_) d eq).symm
  stable := by
    intro u p j agree v
    ext ⟨⟨a,e⟩,d⟩
    have same (e' : E) : p (a,e') = p (a,e) := agree _ _ rfl
    simp only [extract_at,project,part_apply,same]
    rfl
  sparse := by
    intro u D q v supported d z tooMany
    obtain ⟨a,e⟩ := z
    rw [extract_at]
    exact supported d _ tooMany
  frame := fun u x r tags v => Frame.undo_public enc x r (labels pk u) (issued h) t out v tags

end
end Frodo.Security.QuantumPuncture.Rewind.Online

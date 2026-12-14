import SecurityProofs.Quantum.RewindFrame

/-! The GHS extractor uses the public tags of the slots already issued
on each history. The challenge messages and encryption randomness are
needed only to identify the change of database coordinates. -/
namespace Frodo.Security.QuantumPuncture.Rewind.Frame
open QuantumExtract QuantumChallengeCell
open private controlledWrite from SecurityProofs.Quantum.RewindFrame
open scoped Classical
noncomputable section
attribute [local instance 2000] Classical.typeDecidableEq

variable {PK M S R C J H E : Type} [Fintype R] [Fintype H] [Fintype E]
  [Fintype PK] [Fintype M] [Fintype S] [LinearOrder (Address PK M S)]

/-- An allowed query writes the first matching address. A blocked query
leaves the output register untouched. -/
def publicCoherent (enc : PK → M → R → C) (ts : J → Target C PK S)
    (issued : H → List J) (t : H → Target C PK S)
    (out : H → Option (Address PK M S) → Equiv.Perm E) :
    Unitary ((H × E) × DB (Address PK M S) R) :=
  LinearIsometryEquiv.piLpCongrLeft 2 ℂ ℂ (controlledWrite fun h db =>
    if t h ∉ (issued h).map ts
    then out h (extraction (QuantumExtract.fiber (tag enc) (t h)) db)
    else Equiv.refl E)

theorem public_eq_coherent (enc : PK → M → R → C) (x : J → Address PK M S) (r : J → R)
    (ts : J → Target C PK S) (issued : H → List J) (t : H → Target C PK S)
    (out : H → Option (Address PK M S) → Equiv.Perm E)
    (tags : ∀ j, tag enc (x j) (r j) = ts j) :
    publicCoherent enc ts issued t out = coherent enc x r issued t out := by
  unfold publicCoherent coherent
  congr 2
  funext h db
  by_cases ok : allowed enc x r (issued h) (t h)
  · rw [response,ite_eq_left ok,ite_eq_left (by rwa [←funext tags])]
  · rw [response,ite_eq_right ok,ite_eq_right (by rwa [←funext tags])]

variable [Nonempty R]

/-- The publicly implemented extractor commutes with the frame on every
history, including histories with blocked extraction requests. -/
theorem undo_public (enc : PK → M → R → C) (x : J → Address PK M S) (r : J → R)
    (ts : J → Target C PK S) (issued : H → List J) (t : H → Target C PK S)
    (out : H → Option (Address PK M S) → Equiv.Perm E)
    (v : State ((H × E) × DB (Address PK M S) R))
    (tags : ∀ j, tag enc (x j) (r j) = ts j) :
    undo x r (fun he : H × E => issued he.1) (publicCoherent enc ts issued t out v) =
      publicCoherent enc ts issued t out (undo x r (fun he : H × E => issued he.1) v) := by
  rw [public_eq_coherent enc x r ts issued t out tags]
  exact undo_coherent enc x r issued t out v

end
end Frodo.Security.QuantumPuncture.Rewind.Frame

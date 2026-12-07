import SecurityProofs.Figure5.MaskBound
import SecurityProofs.Figure5.DecapGuessProfile

/-! One-user Figure 4 with decapsulation on either side of the challenge.
Every prefix G₂ read and decapsulation counts once toward the row-guess
bound. Each prefix F read and decapsulation counts once toward the prekey
guessing budget. There is no postchallenge decapsulation budget. -/
namespace Frodo.Security.Figure5Profile
open Frodo OracleComp Games Figure5Mask Figure5DecapGuess USimulation
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
attribute [local instance] bytesSampler

abbrev MaskPrefix (p : Profile) (X : Type) :=
  Figure5Mask.Pre (Pub p) (Field p) (Seed p) (Field p) (Field p) (Body p) (Salt p) X
abbrev MaskSuffix (p : Profile) (X : Type) := X → DecapObserver p

/-- All twelve profiles. Messages, prekeys and salts have their actual
profile widths. For an empty salt, the first denominator retains the entire
message length. -/
theorem decap_both_sides_no_later_g2 (p : Profile) (pr : Ietf.Primitives)
    (pre : MaskPrefix p X) (post : MaskSuffix p X) (qG qPre qPost : ℕ)
    (deriv : ∀ pk, Within gPre (pre pk) qG) (prefixBudget : ∀ pk, Within fPre (pre pk) qPre)
    (suffixBudget : ∀ x pk ct z, Within fCost (post x pk ct z) qPost)
    (quiet : ∀ x pk ct z, Within gCost (post x pk ct z) 0)
    (ok : probFailure (runROM (indCCA (saltedFO (pke p pr) (wire p)) 1 1 (Figure5Mask.participant pre post))) = 0) :
    indAdvantage (runROM (indCCA (saltedFO (pke p pr) (wire p)) 1 1 (Figure5Mask.participant pre post))) ok ≤
      (qG:ℝ)/(2:ℝ)^(8*(p.secBytes+p.saltBytes)) + ((qPre+qPost:ℕ):ℝ)/(2:ℝ)^(8*p.secBytes) := by
  have h := indCCA_no_later_g2 (pke p pr) (wire p) (Figure5G2Collision.profile_separated p)
    (Figure5DecapExclusion.profile_binds p) (Figure5Wire.field_inj p.secBytes) pre post qG qPre qPost
    deriv prefixBudget suffixBudget quiet ok
  have salts : Fintype.card (Salt p) = 2^(8*p.saltBytes) := by
    rw [← Fintype.card_congr (SeededEncryption.bytesEquiv p.saltBytes),Fintype.card_fun,Fintype.card_fin]
    simp only [Fintype.card_fin,pow_mul]; rfl
  simpa only [keyspace,salts,Nat.cast_pow,Nat.cast_ofNat,Nat.mul_add,pow_add] using h

def laterDerivationHit (p : Profile) (pr : Ietf.Primitives) (pre : MaskPrefix p X) (post : MaskSuffix p X) : ProbComp Bool := do
  let (key,fb,m,s) ← Figure5DecapGuessCCA.setup (pke p pr) (Salt p) (Field p)
  runROM (afterEvent (pke p pr) (wire p) key.1 key.2 fb m s pre post)

/-- General two-phase version. Only a direct public G₂ query after the
challenge can cause the residual, even when the prefix uses all oracles. -/
theorem decap_both_sides (p : Profile) (pr : Ietf.Primitives)
    (pre : MaskPrefix p X) (post : MaskSuffix p X) (qG qPre qPost : ℕ)
    (deriv : ∀ pk, Within gPre (pre pk) qG) (prefixBudget : ∀ pk, Within fPre (pre pk) qPre)
    (suffixBudget : ∀ x pk ct z, Within fCost (post x pk ct z) qPost)
    (ok : probFailure (runROM (indCCA (saltedFO (pke p pr) (wire p)) 1 1 (Figure5Mask.participant pre post))) = 0) :
    indAdvantage (runROM (indCCA (saltedFO (pke p pr) (wire p)) 1 1 (Figure5Mask.participant pre post))) ok ≤
      (probOutput (laterDerivationHit p pr pre post) true).toReal +
        (qG:ℝ)/(2:ℝ)^(8*(p.secBytes+p.saltBytes)) + ((qPre+qPost:ℕ):ℝ)/(2:ℝ)^(8*p.secBytes) := by
  have h := indCCA_later_g2 (pke p pr) (wire p) (Figure5G2Collision.profile_separated p)
    (Figure5DecapExclusion.profile_binds p) (Figure5Wire.field_inj p.secBytes) pre post qG qPre qPost
    deriv prefixBudget suffixBudget ok
  have salts : Fintype.card (Salt p) = 2^(8*p.saltBytes) := by
    rw [← Fintype.card_congr (SeededEncryption.bytesEquiv p.saltBytes),Fintype.card_fun,Fintype.card_fin]
    simp only [Fintype.card_fin,pow_mul]; rfl
  simpa only [laterDerivationHit,keyspace,salts,Nat.cast_pow,Nat.cast_ofNat,Nat.mul_add,pow_add] using h

end
end Frodo.Security.Figure5Profile

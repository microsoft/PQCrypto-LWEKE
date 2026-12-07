import SecurityProofs.Quantum.Figure5.MeasuredMultiProgrammed
import SecurityProofs.Quantum.Figure5.ClockSaltBlind

/-! Separate the genuine duplicate-public-key event from shared G₁ collisions.
Distinctness is not presumed of the actual key generation or its fixed Gen. -/
namespace Frodo.Security.Figure5MeasuredMulti
open Frodo Figure5Profile Figure5QuantumCPA Figure5MixtureSecurity Figure5Expansion
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5Profile.finitePub Figure5QuantumCPA.bodyFinite Figure5QuantumCPA.inputFinite
set_option linter.unusedSectionVars false
set_option maxRecDepth 6500
set_option maxHeartbeats 600000
variable {p : Profile}
open private Figure5MeasuredMulti.zeroSlot from SecurityProofs.Quantum.Figure5.MeasuredMulti

private def generation (u : ℕ) (pr : Ietf.Primitives) (coins : Fin u → KeyCoins p) : Config p u 0 :=
  generate (cap:=0) pr coins (fun _ _ => Figure5MeasuredMulti.zeroSlot p)
    (fun _ => Vector.replicate p.secBytes 0) (fun _ => Vector.replicate p.secBytes 0)

def duplicateKeyMass (p : Profile) (base : Ietf.Primitives) (u : ℕ) : ℝ :=
  mean (SHAKEMatrix.flat (Fin u → KeyCoins p)) fun coins =>
    mean (tableLaw p) fun T => Figure5ProspectiveCollision.bad (generation u (primitives p base T) coins).pubs

def digestBadMass (p : Profile) (base : Ietf.Primitives) (u cap : ℕ) : ℝ :=
  setupMean (p:=p) (u:=u) (cap:=cap) base fun _ cfg _ =>
    Figure5ProspectiveCollision.bad (cfg.g ∘ cfg.pubs)

/-- A genuine repeated registered key forces equal digests; otherwise the
birthday term counts the registered keys rather than slots. -/
theorem digestBadMass_le (p : Profile) (base : Ietf.Primitives) (u cap : ℕ) :
    digestBadMass p base u cap ≤ duplicateKeyMass p base u + (u.choose 2 : ℝ) / Fintype.card (Field p) := by
  let Y := (u.choose 2 : ℝ) / Fintype.card (Field p)
  unfold digestBadMass setupMean duplicateKeyMass
  simp only [const_mean]
  have nn (coins : Fin u → KeyCoins p) (T : Table p) :
      (mean (SHAKEMatrix.flat (G₁ p)) fun g =>
        Figure5ProspectiveCollision.bad (g ∘ (generation u (primitives p base T) coins).pubs)) ≤
      Figure5ProspectiveCollision.bad (generation u (primitives p base T) coins).pubs + Y := by
    let pk := (generation u (primitives p base T) coins).pubs
    change Figure5ProspectiveCollision.collisionMass (SHAKEMatrix.flat (G₁ p)) (fun g => g ∘ pk) ≤
      Figure5ProspectiveCollision.bad pk + Y
    simpa only [Fintype.card_fin,Y] using Figure5ProspectiveCollision.digest_or_duplicate (Y:=Field p) pk
  have point := mean_mono (SHAKEMatrix.flat (Fin u → KeyCoins p)) (fun coins _ =>
    mean_mono (tableLaw p) (fun T _ => nn coins T))
  simp only [mean_add,const_mean] at point
  exact point

end
end Frodo.Security.Figure5MeasuredMulti

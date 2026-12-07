import SecurityProofs.Figure5.MaskReplayCCA
import SecurityProofs.Figure5.MaskProfile
import SecurityProofs.Figure5.DecapToIND

/-! A public-key base-IND reduction for an adaptive two-phase Figure 4
attacker, with the exact probability that its honest challenge repeats a
prechallenge decapsulation. -/
namespace Frodo.Security.Figure5Profile
open Frodo Games OracleComp Figure5Game Figure5DecapGuess Figure5MaskReplay USimulation
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
attribute [local instance] bytesSampler

theorem both_sides_to_base_gap (p : Profile) (pr : Ietf.Primitives)
    (pre : MaskPrefix p X) (post : MaskSuffix p X) (qG qF qD : ℕ)
    (hg : ∀ pk ct z, Within gCost (observer pre post pk ct z) qG)
    (hf : ∀ pk ct z, Within fCost (observer pre post pk ct z) qF)
    (hd : ∀ pk ct z, Within Figure5CrossReject.decapsCost (observer pre post pk ct z) qD) :
    let P := pke p pr
    let w := wire p
    |Figure5Public.Pr (runROM (restore false (marked P w 1 1 (Figure5Mask.participant pre post)))) -
      Figure5Public.Pr (runROM (restore true (marked P w 1 1 (Figure5Mask.participant pre post))))| ≤
      oneChallengeBound p pr (observer pre post) qG qF qD + Figure5Public.Pr (replayGame P w pre) := by
  exact (transfer_gap _ _ pre post).trans (add_le_add_left (decap_to_base_indCPA_gap p pr _ qG qF qD hg hf hd) _)

theorem both_sides_to_base (p : Profile) (pr : Ietf.Primitives)
    (pre : MaskPrefix p X) (post : MaskSuffix p X) (qG qF qD : ℕ)
    (hg : ∀ pk ct z, Within gCost (observer pre post pk ct z) qG)
    (hf : ∀ pk ct z, Within fCost (observer pre post pk ct z) qF)
    (hd : ∀ pk ct z, Within Figure5CrossReject.decapsCost (observer pre post pk ct z) qD)
    (ok : probFailure (runROM (indCCA (saltedFO (pke p pr) (wire p)) 1 1 (Figure5Mask.participant pre post))) = 0) :
    indAdvantage (runROM (indCCA (saltedFO (pke p pr) (wire p)) 1 1 (Figure5Mask.participant pre post))) ok ≤
      oneChallengeBound p pr (observer pre post) qG qF qD + Figure5Public.Pr (replayGame (pke p pr) (wire p) pre) := by
  rw [Figure5Game.normalized]
  exact both_sides_to_base_gap p pr pre post qG qF qD hg hf hd
end
end Frodo.Security.Figure5Profile

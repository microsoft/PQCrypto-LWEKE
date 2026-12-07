import SecurityProofs.Figure5.MaskReplayIND
import SecurityProofs.Figure5.EarlyCipherGame
import SecurityProofs.Figure5.MaskReplaySalt

/-! The two-phase one-user Figure 4 experiment reduced to base IND, with
an explicit replay correction for every Frodo and eFrodo profile. -/
namespace Frodo.Security.Figure5Profile
open Frodo Games OracleComp Figure5Game Figure5DecapGuess Figure5MaskReplay USimulation
open Figure5CrossReject (decapsCost)
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
attribute [local instance] bytesSampler

def earlierReplayBound (p : Profile) (qGpre qDpre : ℕ) : ℝ :=
  min ((qDpre:ℝ)/(2:ℝ)^(8*p.saltBytes))
    (((qGpre:ℝ)+2*qDpre)/(2:ℝ)^(8*(p.secBytes+p.saltBytes)))

theorem replay_to_budgets (p : Profile) (pr : Ietf.Primitives) (pre : MaskPrefix p X) (qGpre qDpre : ℕ)
    (pg : ∀ pk, Within (projected gCost) (pre pk) qGpre)
    (pd : ∀ pk, Within (projected decapsCost) (pre pk) qDpre) :
    Figure5Public.Pr (replayGame (pke p pr) (wire p) pre) ≤ earlierReplayBound p qGpre qDpre := by
  apply le_min _ (Figure5EarlyCipher.profile_bound p pr pre qGpre qDpre pg pd)
  have salts : Fintype.card (Salt p) = 2^(8*p.saltBytes) := by
    rw [← Fintype.card_congr (SeededEncryption.bytesEquiv p.saltBytes),Fintype.card_fun,Fintype.card_fin]
    simp only [Fintype.card_fin,pow_mul]; rfl
  simpa only [salts,Nat.cast_pow,Nat.cast_ofNat] using salt_bound (pke p pr) (wire p) pre qDpre pd

theorem two_phase_to_base_gap (p : Profile) (pr : Ietf.Primitives)
    (pre : MaskPrefix p X) (post : MaskSuffix p X) (qG qF qD qGpre qDpre : ℕ)
    (hg : ∀ pk ct z, Within gCost (observer pre post pk ct z) qG)
    (hf : ∀ pk ct z, Within fCost (observer pre post pk ct z) qF)
    (hd : ∀ pk ct z, Within decapsCost (observer pre post pk ct z) qD)
    (pg : ∀ pk, Within (projected gCost) (pre pk) qGpre)
    (pd : ∀ pk, Within (projected decapsCost) (pre pk) qDpre) :
    let P := pke p pr
    let w := wire p
    |Figure5Public.Pr (runROM (restore false (marked P w 1 1 (Figure5Mask.participant pre post)))) -
      Figure5Public.Pr (runROM (restore true (marked P w 1 1 (Figure5Mask.participant pre post))))| ≤
      oneChallengeBound p pr (observer pre post) qG qF qD + earlierReplayBound p qGpre qDpre :=
  (both_sides_to_base_gap p pr pre post qG qF qD hg hf hd).trans
    (add_le_add_right (replay_to_budgets p pr pre qGpre qDpre pg pd) _)

theorem two_phase_to_base (p : Profile) (pr : Ietf.Primitives)
    (pre : MaskPrefix p X) (post : MaskSuffix p X) (qG qF qD qGpre qDpre : ℕ)
    (hg : ∀ pk ct z, Within gCost (observer pre post pk ct z) qG)
    (hf : ∀ pk ct z, Within fCost (observer pre post pk ct z) qF)
    (hd : ∀ pk ct z, Within decapsCost (observer pre post pk ct z) qD)
    (pg : ∀ pk, Within (projected gCost) (pre pk) qGpre)
    (pd : ∀ pk, Within (projected decapsCost) (pre pk) qDpre)
    (ok : probFailure (runROM (indCCA (saltedFO (pke p pr) (wire p)) 1 1 (Figure5Mask.participant pre post))) = 0) :
    indAdvantage (runROM (indCCA (saltedFO (pke p pr) (wire p)) 1 1 (Figure5Mask.participant pre post))) ok ≤
      oneChallengeBound p pr (observer pre post) qG qF qD + earlierReplayBound p qGpre qDpre := by
  rw [Figure5Game.normalized]
  exact two_phase_to_base_gap p pr pre post qG qF qD qGpre qDpre hg hf hd pg pd

end
end Frodo.Security.Figure5Profile

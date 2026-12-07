import SecurityProofs.Figure5.MaskReplayBound
import SecurityProofs.Figure5.OneChallengeFormLaw
import SecurityProofs.Figure5.OneChallengeFormBudget

/-! Reduction to base IND for any Figure 4 attacker on one user with one
permitted challenge, including attackers that never ask a challenge. The
budgets count each permitted source query once over the whole execution. -/
namespace Frodo.Security.Figure5Profile
open Frodo Games OracleComp Figure5Game Figure5DecapGuess Figure5MaskReplay USimulation
open Figure5OneChallengeForm (pre post split_budget moved_budget raw_law)
open Figure5CrossReject (decapsCost)
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
attribute [local instance] bytesSampler
set_option maxHeartbeats 700000

theorem arbitrary_one_to_base_gap (p : Profile) (pr : Ietf.Primitives) (A : Attacker p 1) (qG qF qD : ℕ)
    (hg : ∀ pub, Within gCost (A pub) qG) (hf : ∀ pub, Within fCost (A pub) qF)
    (hd : ∀ pub, Within decapsCost (A pub) qD) :
    |Figure5Public.Pr (runROM (restore false (marked (pke p pr) (wire p) 1 1 A))) -
      Figure5Public.Pr (runROM (restore true (marked (pke p pr) (wire p) 1 1 A)))| ≤
      oneChallengeBound p pr (observer (pre A) (post A)) qG qF qD + earlierReplayBound p qG qD := by
  have eq (b : Bool) : Figure5Public.Pr (runROM (restore b (marked (pke p pr) (wire p) 1 1 (Figure5Mask.participant (pre A) (post A))))) =
      Figure5Public.Pr (runROM (restore b (marked (pke p pr) (wire p) 1 1 A))) :=
    congrArg (fun d : PMF (Option Bool) => (d (some true)).toReal) (raw_law (pke p pr) (wire p) A b)
  rw [← eq false,← eq true]
  exact two_phase_to_base_gap p pr (pre A) (post A) qG qF qD qG qD
    (moved_budget A _ _ hg) (moved_budget A _ _ hf) (moved_budget A _ _ hd)
    (fun pk => split_budget _ _ _ (hg fun _ => pk)) (fun pk => split_budget _ _ _ (hd fun _ => pk))

/-- The normalized IND-CCA advantage for the same unrestricted source attacker. -/
theorem arbitrary_one_to_base (p : Profile) (pr : Ietf.Primitives) (A : Attacker p 1) (qG qF qD : ℕ)
    (hg : ∀ pub, Within gCost (A pub) qG) (hf : ∀ pub, Within fCost (A pub) qF)
    (hd : ∀ pub, Within decapsCost (A pub) qD)
    (ok : probFailure (runROM (indCCA (saltedFO (pke p pr) (wire p)) 1 1 A)) = 0) :
    indAdvantage (runROM (indCCA (saltedFO (pke p pr) (wire p)) 1 1 A)) ok ≤
      oneChallengeBound p pr (observer (pre A) (post A)) qG qF qD + earlierReplayBound p qG qD := by
  rw [Figure5Game.normalized]
  exact arbitrary_one_to_base_gap p pr A qG qF qD hg hf hd

end
end Frodo.Security.Figure5Profile

import SecurityProofs.Figure5.SlotReduction
import SecurityProofs.Figure5.SlotBudget
import SecurityProofs.Figure5.UserHybridBound
import SecurityProofs.Figure5.OneChallengeFormIND

/-! One-user, arbitrary-cap security for the Figure 4 game instantiated by
the Figure 5 salted transform. Each locally generated challenge uses one
public G₂ query and one F query. Decapsulation requests use the external
receiver and retain the source attacker's budget. -/
namespace Frodo.Security.Figure5Profile
open Frodo Games OracleComp USimulation Figure5Game
open Figure5DecapGuess (gCost fCost)
open Figure5CrossReject (decapsCost)
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
attribute [local instance] bytesSampler

def slotAttacker (p : Profile) (pr : Ietf.Primitives) (cap : ℕ) (A : Attacker p 1)
    (s : Fin cap) : Attacker p 1 :=
  Figure5SlotHybrid.reduction (saltedFO (pke p pr) (wire p)) cap s.val A

def slotObserver (p : Profile) (pr : Ietf.Primitives) (cap : ℕ) (A : Attacker p 1)
    (s : Fin cap) : DecapObserver p :=
  let B := slotAttacker p pr cap A s
  Figure5MaskReplay.observer (Figure5OneChallengeForm.pre B) (Figure5OneChallengeForm.post B)

def slotBound (p : Profile) (pr : Ietf.Primitives) (cap : ℕ) (A : Attacker p 1)
    (qG qF qD : ℕ) (s : Fin cap) : ℝ :=
  let g := qG+(cap-1)
  let f := qF+(cap-1)
  oneChallengeBound p pr (slotObserver p pr cap A s) g f qD + earlierReplayBound p g qD

private theorem slot_restore (p : Profile) (pr : Ietf.Primitives) (cap : ℕ) (b : Bool) (A : Attacker p 1) :
    Figure5SlotHybrid.branch (saltedFO (pke p pr) (wire p)) cap b A =
      restore b (marked (pke p pr) (wire p) 1 cap A) := by
  rw [← Figure5UserHybrid.game_restore]
  simp only [Figure5SlotHybrid.branch,Figure5SlotHybrid.eval,Figure5UserHybrid.game,Figure5UserHybrid.run_play]

/-- Each adjacent pair of hybrids uses the real one-user, cap-one game.
The shadow blacklist only suppresses decapsulation queries. -/
theorem slot_gap (p : Profile) (pr : Ietf.Primitives) (cap : ℕ) (A : Attacker p 1) (qG qF qD : ℕ)
    (hg : ∀ pub, Within gCost (A pub) qG) (hf : ∀ pub, Within fCost (A pub) qF)
    (hd : ∀ pub, Within decapsCost (A pub) qD) (s : Fin cap) :
    Figure5SlotHybrid.gap (saltedFO (pke p pr) (wire p)) 1 (slotAttacker p pr cap A s) ≤
      slotBound p pr cap A qG qF qD s := by
  unfold Figure5SlotHybrid.gap ProbComp.advantage₂'
  rw [slot_restore,slot_restore]
  apply arbitrary_one_to_base_gap
  · exact fun pub => Figure5SlotBudget.g_bound (pke p pr) (wire p) pub s (A pub) qG (hg pub)
  · exact fun pub => Figure5SlotBudget.f_bound (pke p pr) (wire p) pub s (A pub) qF (hf pub)
  · exact fun pub => Figure5SlotBudget.d_bound (pke p pr) (wire p) pub s (A pub) qD (hd pub)

/-- The raw branch gap of an arbitrary source attack, including early
termination and failure, for every cap and all twelve parameter profiles. -/
theorem one_user_to_base_gap (p : Profile) (pr : Ietf.Primitives) (cap : ℕ) (A : Attacker p 1)
    (qG qF qD : ℕ) (hg : ∀ pub, Within gCost (A pub) qG) (hf : ∀ pub, Within fCost (A pub) qF)
    (hd : ∀ pub, Within decapsCost (A pub) qD) :
    |Figure5Public.Pr (runROM (restore false (marked (pke p pr) (wire p) 1 cap A))) -
      Figure5Public.Pr (runROM (restore true (marked (pke p pr) (wire p) 1 cap A)))| ≤
        ∑ s : Fin cap, slotBound p pr cap A qG qF qD s := by
  rw [← slot_restore,← slot_restore]
  apply (Figure5SlotHybrid.raw_bound (saltedFO (pke p pr) (wire p)) cap A).trans
  exact Finset.sum_le_sum (fun s _ => slot_gap p pr cap A qG qF qD hg hf hd s)

/-- Normalized advantage in the original Figure 4 game with one public
key, a shared ROM, and up to cap adaptive challenge requests. -/
theorem one_user_to_base_indCPA (p : Profile) (pr : Ietf.Primitives) (cap : ℕ) (A : Attacker p 1)
    (qG qF qD : ℕ) (hg : ∀ pub, Within gCost (A pub) qG) (hf : ∀ pub, Within fCost (A pub) qF)
    (hd : ∀ pub, Within decapsCost (A pub) qD)
    (ok : probFailure (runROM (indCCA (saltedFO (pke p pr) (wire p)) 1 cap A)) = 0) :
    indAdvantage (runROM (indCCA (saltedFO (pke p pr) (wire p)) 1 cap A)) ok ≤
      ∑ s : Fin cap, slotBound p pr cap A qG qF qD s := by
  rw [Figure5Game.normalized]
  exact one_user_to_base_gap p pr cap A qG qF qD hg hf hd

/-- A zero cap makes the two actual branches equal, independent of all
hash and decapsulation budgets and of whether the participant terminates. -/
theorem one_user_zero_cap_law (p : Profile) (pr : Ietf.Primitives) (A : Attacker p 1) :
    restore false (marked (pke p pr) (wire p) 1 0 A) =
      restore true (marked (pke p pr) (wire p) 1 0 A) := by
  rw [← slot_restore,← slot_restore,← Figure5SlotHybrid.endpoints _ 0 A false,← Figure5SlotHybrid.endpoints _ 0 A true]
  rfl

theorem one_user_zero_cap (p : Profile) (pr : Ietf.Primitives) (A : Attacker p 1)
    (ok : probFailure (runROM (indCCA (saltedFO (pke p pr) (wire p)) 1 0 A)) = 0) :
    indAdvantage (runROM (indCCA (saltedFO (pke p pr) (wire p)) 1 0 A)) ok = 0 := by
  rw [Figure5Game.normalized]
  change |Figure5Public.Pr (runROM _) - Figure5Public.Pr (runROM _)| = 0
  rw [one_user_zero_cap_law,sub_self,abs_zero]

end
end Frodo.Security.Figure5Profile

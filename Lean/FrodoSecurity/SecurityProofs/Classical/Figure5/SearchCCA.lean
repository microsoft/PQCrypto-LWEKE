import SecurityProofs.Classical.Figure5.OneUserIdeal

/-! Stop the Figure 5 reduction at the event that a recorded list contains
the hidden uniform plaintext. This event can be transported between noise
laws before converting it to a distinguishing advantage. -/
namespace Frodo.Security.Figure5Profile
open Frodo Ietf Games OracleComp USimulation Figure5Game Figure5MaskReplay
open Figure5DecapGuess (gCost fCost)
open Figure5CrossReject (decapsCost)
open Figure5OneChallengeForm (pre post moved_budget)
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
attribute [local instance] finitePub finiteSK bytesSampler
set_option maxHeartbeats 1500000

def searchCorrection (p : Profile) (g f d : ℕ) (δ a : ℝ) : ℝ :=
  (f:ℝ)/(2:ℝ)^(8*p.secBytes) + (if d=0 then 0 else (g:ℝ)*δ) +
    (d:ℝ)*a + earlierReplayBound p g d

theorem one_search_gap (p : Profile) (pr : Primitives) (B : Attacker p 1)
    (g f d : ℕ) (hg : ∀ pub, Within gCost (B pub) g)
    (hf : ∀ pub, Within fCost (B pub) f) (hd : ∀ pub, Within decapsCost (B pub) d)
    (a : ℝ) (nn : 0 ≤ a) (cap : ∀ pk m ct, Figure5CipherAtom.atom (pke p pr) pk m ct ≤ a) :
    let C := observer (pre B) (post B)
    |Figure5Public.Pr (runROM (restore false (marked (pke p pr) (wire p) 1 1 B))) -
     Figure5Public.Pr (runROM (restore true (marked (pke p pr) (wire p) 1 1 B)))| ≤
      searchAdvantage (Figure5RevealListIND.recover g (pke p pr) (simList p pr C)) +
        searchCorrection p g f d (seededFailure p pr) a := by
  let C := observer (pre B) (post B)
  let H := searchAdvantage (Figure5RevealListIND.recover g (pke p pr) (simList p pr C))
  have bg := moved_budget B _ _ hg
  have hit : (probOutput (simHit p pr C) true).toReal ≤ H :=
    Figure5SimReveal.to_list (pke p pr) (wire p) (Figure5Wire.decodeField p.secBytes)
      (fun m => Figure5Wire.decode_field m) (simAfter p pr C) g
      (fun pk fb d ct z => Figure5SimDec.run_budget _ _ _ pk d fb
        (Figure5DecapGuessROMGame.logged ct) _ [] g (bg pk ct z))
  have gap := one_gap_of_list_bound p pr B g f d hg hf hd (fun _ => a) (fun _ => nn) cap
    (H-(g:ℝ)/(2:ℝ)^(8*p.secBytes)) (by simpa using hit)
  rw [UCCAAverage.expect_const _ (real_keys p pr) a] at gap
  apply gap.trans_eq
  change _ = H + searchCorrection p g f d _ a
  rw [spreadCorrection,searchCorrection,add_div]
  ring

open private singleton_game from SecurityProofs.Figure5.MultiToIND

theorem multi_search (p : Profile) (pr : Primitives) (u c : ℕ) (A : Attacker p u)
    (qG qF d : ℕ) (hg : ∀ pub, Within gCost (A pub) qG)
    (hf : ∀ pub, Within fCost (A pub) qF) (hd : ∀ pub, Within decapsCost (A pub) d)
    (ok : probFailure (runROM (indCCA (saltedFO (pke p pr) (wire p)) u c A)) = 0)
    (a : ℝ) (nn : 0 ≤ a) (cap : ∀ pk m ct, Figure5CipherAtom.atom (pke p pr) pk m ct ≤ a) :
    let N := u*c
    let g := qG+(N-1)+d
    let f := qF+(N-1)+2*d
    indAdvantage (runROM (indCCA (saltedFO (pke p pr) (wire p)) u c A)) ok ≤
      (∑ j : Fin u, ∑ s : Fin c, searchAdvantage
        (Figure5RevealListIND.recover g (pke p pr) (pairList p pr c A j s))) +
      (N:ℝ)*searchCorrection p g f d (seededFailure p pr) a := by
  let g := qG+(u*c-1)+d
  let f := qF+(u*c-1)+2*d
  let H := fun j s => searchAdvantage (Figure5RevealListIND.recover g (pke p pr) (pairList p pr c A j s))
  let k := searchCorrection p g f d (seededFailure p pr) a
  apply le_trans (multi_of_slot_gaps p pr u c A ok (fun j s => H j s + k) ?_) (le_of_eq ?_)
  · intro j s
    obtain ⟨bg,bf,bd⟩ := pair_budgets p pr c A j s qG qF d hg hf hd
    unfold Figure5SlotHybrid.gap
    rw [←singleton_game,←singleton_game,Figure5UserHybrid.game_restore,Figure5UserHybrid.game_restore]
    exact one_search_gap p pr _ g f d bg bf bd a nn cap
  · simp only [H,k,g,f,Finset.sum_add_distrib,Finset.sum_const,Finset.card_univ,Fintype.card_fin,
      nsmul_eq_mul,Nat.cast_mul,mul_assoc]

theorem one_search (p : Profile) (pr : Primitives) (B : Attacker p 1)
    (g f d : ℕ) (hg : ∀ pub, Within gCost (B pub) g)
    (hf : ∀ pub, Within fCost (B pub) f) (hd : ∀ pub, Within decapsCost (B pub) d)
    (ok : probFailure (runROM (indCCA (saltedFO (pke p pr) (wire p)) 1 1 B)) = 0)
    (a : ℝ) (nn : 0 ≤ a) (cap : ∀ pk m ct, Figure5CipherAtom.atom (pke p pr) pk m ct ≤ a) :
    indAdvantage (runROM (indCCA (saltedFO (pke p pr) (wire p)) 1 1 B)) ok ≤
      searchAdvantage (Figure5RevealListIND.recover g (pke p pr) (simList p pr (observer (pre B) (post B)))) +
        searchCorrection p g f d (seededFailure p pr) a := by
  rw [Figure5Game.normalized]
  exact one_search_gap p pr B g f d hg hf hd a nn cap

end
end Frodo.Security.Figure5Profile

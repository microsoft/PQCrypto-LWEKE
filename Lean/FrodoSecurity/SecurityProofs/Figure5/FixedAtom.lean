import SecurityProofs.Figure5.MultiToIND
import SecurityProofs.Figure5.MixtureList

/-! A signed ordinary base IND test and a supplied ciphertext probability
bound for the genuine Figure 4 experiment. The sign of the test is the same
at every fixed seed-expansion table, allowing subsequent averaging. -/
namespace Frodo.Security.Figure5Profile
open Frodo Games OracleComp OracleSpec USimulation Figure5Game Figure5MaskReplay
open Figure5DecapGuess (gCost fCost)
open Figure5CrossReject (decapsCost)
open Figure5OneChallengeForm (pre post raw_law moved_budget split_budget)
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
set_option maxHeartbeats 1600000
attribute [local instance] finitePub finiteSK bytesSampler

def spreadCorrection (p : Profile) (g f d : ℕ) (δ a : ℝ) : ℝ :=
  ((g:ℝ)+f)/(2:ℝ)^(8*p.secBytes) + (if d=0 then 0 else (g:ℝ)*δ) +
    (d:ℝ)*a + earlierReplayBound p g d

theorem one_gap_of_list_bound (p : Profile) (pr : Ietf.Primitives) (B : Attacker p 1)
    (g f d : ℕ) (hg : ∀ pub, Within gCost (B pub) g)
    (hf : ∀ pub, Within fCost (B pub) f) (hd : ∀ pub, Within decapsCost (B pub) d)
    (a : Pub p → ℝ) (nn : ∀ pk, 0 ≤ a pk)
    (cap : ∀ pk m ct, Figure5CipherAtom.atom (pke p pr) pk m ct ≤ a pk)
    (score : ℝ) (hit : (probOutput (simHit p pr (observer (pre B) (post B))) true).toReal ≤
      score + (g:ℝ)/(2:ℝ)^(8*p.secBytes)) :
    |Figure5Public.Pr (runROM (restore false (marked (pke p pr) (wire p) 1 1 B))) -
     Figure5Public.Pr (runROM (restore true (marked (pke p pr) (wire p) 1 1 B)))| ≤
      score + spreadCorrection p g f d (seededFailure p pr) (UCCAAverage.expect (pke p pr).keygen (fun ks => a ks.1)) := by
  let P := pke p pr
  let w := wire p
  let C := observer (pre B) (post B)
  have hG := moved_budget B _ _ hg
  have hF := moved_budget B _ _ hf
  have hD := moved_budget B _ _ hd
  have unlisted := Figure5FreshAccept.audit_bound P w (Figure5G2Collision.profile_separated p)
    (Figure5Wire.decodeField p.secBytes) C d hD a nn cap
  have one := decap_gap_of_bounds p pr C g f d hG hF hD _ _ hit unlisted
  have replay := replay_to_budgets p pr (pre B) g d
    (fun pk => split_budget _ _ _ (hg fun _ => pk)) (fun pk => split_budget _ _ _ (hd fun _ => pk))
  have move := transfer_gap P w (pre B) (post B)
  have e (b : Bool) : Figure5Public.Pr (runROM (restore b (marked P w 1 1
      (Figure5Mask.participant (pre B) (post B))))) =
      Figure5Public.Pr (runROM (restore b (marked P w 1 1 B))) :=
    congrArg (fun law : PMF (Option Bool) => (law (some true)).toReal) (raw_law P w B b)
  rw [← e false,← e true]
  have all := move.trans (add_le_add one replay)
  simpa only [C,spreadCorrection,add_assoc] using all

private theorem signed_one (p : Profile) (pr : Ietf.Primitives) (B : Attacker p 1)
    (g f d : ℕ) (hg : ∀ pub, Within gCost (B pub) g)
    (hf : ∀ pub, Within fCost (B pub) f) (hd : ∀ pub, Within decapsCost (B pub) d)
    (a : Pub p → ℝ) (nn : ∀ pk, 0 ≤ a pk)
    (cap : ∀ pk m ct, Figure5CipherAtom.atom (pke p pr) pk m ct ≤ a pk) :
    let C := observer (pre B) (post B)
    |Figure5Public.Pr (runROM (restore false (marked (pke p pr) (wire p) 1 1 B))) -
     Figure5Public.Pr (runROM (restore true (marked (pke p pr) (wire p) 1 1 B)))| ≤
      signedList p pr g (simList p pr C) + spreadCorrection p g f d (seededFailure p pr) (UCCAAverage.expect (pke p pr).keygen (fun ks => a ks.1)) :=
  one_gap_of_list_bound p pr B g f d hg hf hd a nn cap _
    (simHit_to_signed p pr _ g (moved_budget B _ _ hg))

open private singleton_game from SecurityProofs.Figure5.MultiToIND

/-- Telescope the actual branch games before choosing the estimate for each slot. -/
theorem multi_of_slot_gaps (p : Profile) (pr : Ietf.Primitives) (u c : ℕ) (A : Attacker p u)
    (ok : probFailure (runROM (indCCA (saltedFO (pke p pr) (wire p)) u c A)) = 0)
    (V : Fin u → Fin c → ℝ)
    (pair : ∀ j s, Figure5SlotHybrid.gap (saltedFO (pke p pr) (wire p)) 1
      (pairAttacker p pr c A j s) ≤ V j s) :
    indAdvantage (runROM (indCCA (saltedFO (pke p pr) (wire p)) u c A)) ok ≤
      ∑ j, ∑ s, V j s := by
  let Q := saltedFO (SS:=Field p) (pke p pr) (wire p)
  rw [Figure5Game.normalized,←Figure5UserHybrid.game_restore,←Figure5UserHybrid.game_restore]
  apply (Figure5UserHybrid.raw_bound Q u c A).trans
  apply Finset.sum_le_sum; intro j _
  rw [singleton_game,singleton_game]
  apply (Figure5SlotHybrid.raw_bound Q c (Figure5UserHybrid.reduction Q c j A)).trans
  exact Finset.sum_le_sum fun s _ => pair j s

/-- The normalized multi-user bound with a uniform ciphertext-atom cap.
Every term involving the adversary uses a fixed bit orientation. -/
theorem multi_to_signed_atom (p : Profile) (pr : Ietf.Primitives) (u c : ℕ) (A : Attacker p u)
    (qG qF qD : ℕ) (hg : ∀ pub, Within gCost (A pub) qG) (hf : ∀ pub, Within fCost (A pub) qF)
    (hd : ∀ pub, Within decapsCost (A pub) qD)
    (ok : probFailure (runROM (indCCA (saltedFO (pke p pr) (wire p)) u c A)) = 0)
    (a : Pub p → ℝ) (nn : ∀ pk, 0 ≤ a pk) (cap : ∀ pk m ct, Figure5CipherAtom.atom (pke p pr) pk m ct ≤ a pk) :
    let N := u*c
    let g := qG+(N-1)+qD
    let f := qF+(N-1)+2*qD
    indAdvantage (runROM (indCCA (saltedFO (pke p pr) (wire p)) u c A)) ok ≤
      (∑ j : Fin u, ∑ s : Fin c, signedList p pr g (pairList p pr c A j s)) +
        (N:ℝ)*spreadCorrection p g f qD (seededFailure p pr) (UCCAAverage.expect (pke p pr).keygen (fun ks => a ks.1)) := by
  let P := pke p pr
  let w := wire p
  let Q := saltedFO (SS:=Field p) P w
  let g := qG+(u*c-1)+qD
  let f := qF+(u*c-1)+2*qD
  let k := spreadCorrection p g f qD (seededFailure p pr) (UCCAAverage.expect (pke p pr).keygen (fun ks => a ks.1))
  let v := fun (j : Fin u) (s : Fin c) => signedList p pr g (pairList p pr c A j s)
  calc
    _ ≤ ∑ j : Fin u, ∑ s : Fin c, (v j s + k) := by
      apply multi_of_slot_gaps p pr u c A ok
      intro j s
      let B := pairAttacker p pr c A j s
      obtain ⟨bg,bf,bd⟩ := pair_budgets p pr c A j s qG qF qD hg hf hd
      change Figure5SlotHybrid.gap Q 1 B ≤ _
      unfold Figure5SlotHybrid.gap
      rw [←singleton_game,←singleton_game,Figure5UserHybrid.game_restore,Figure5UserHybrid.game_restore]
      exact signed_one p pr B g f qD bg bf bd a nn cap
    _ = _ := by
      simp only [v,k,g,f,Finset.sum_add_distrib,Finset.sum_const,Finset.card_univ,Fintype.card_fin,
        nsmul_eq_mul,Nat.cast_mul,mul_assoc]

end
end Frodo.Security.Figure5Profile

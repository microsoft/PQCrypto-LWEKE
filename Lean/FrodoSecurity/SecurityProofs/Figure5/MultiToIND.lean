import SecurityProofs.Figure5.UserHybridBound
import SecurityProofs.Figure5.UserBudget
import SecurityProofs.Figure5.SlotReduction
import SecurityProofs.Figure5.OneChallengeFormIND

/-! Multi-user, multi-challenge CCA in the shared Figure 5 random oracle
model, for all Frodo and eFrodo parameter profiles. Each user and challenge
slot gives an explicit base list distinguisher. -/
namespace Frodo.Security.Figure5Profile
open Frodo Games OracleComp OracleSpec USimulation Figure5Game
open Figure5DecapGuess (gCost fCost)
open Figure5CrossReject (decapsCost)
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 1250000
attribute [local instance] bytesSampler

/-- The external one-user, cap-one participant for a particular user and slot. -/
def pairAttacker (p : Profile) (pr : Ietf.Primitives) (cap : ℕ) (A : Attacker p u)
    (j : Fin u) (s : Fin cap) : Attacker p 1 :=
  let scheme := saltedFO (SS:=Field p) (pke p pr) (wire p)
  Figure5SlotHybrid.reduction scheme cap s.val (Figure5UserHybrid.reduction scheme cap j A)

def pairObserver (p : Profile) (pr : Ietf.Primitives) (cap : ℕ) (A : Attacker p u)
    (j : Fin u) (s : Fin cap) : DecapObserver p :=
  let B := pairAttacker p pr cap A j s
  Figure5MaskReplay.observer (Figure5OneChallengeForm.pre B) (Figure5OneChallengeForm.post B)

private theorem otherSlots (j : Fin u) (s : Fin cap) : (u-1)*cap+(cap-1) = u*cap-1 := by
  have su : (u-1)+1=u := by have := j.isLt; omega
  have sc : 0<cap := by have := s.isLt; omega
  have total := congrArg (fun n => n*cap) su
  simp only [Nat.add_mul,Nat.one_mul] at total
  omega

/-- Only the external slot is omitted from the local encapsulations. Other
receivers' permitted decapsulations can use G₂ once and F twice each. -/
theorem pair_budgets (p : Profile) (pr : Ietf.Primitives) (cap : ℕ) (A : Attacker p u)
    (j : Fin u) (s : Fin cap) (qG qF qD : ℕ)
    (hg : ∀ pub, Within gCost (A pub) qG) (hf : ∀ pub, Within fCost (A pub) qF)
    (hd : ∀ pub, Within decapsCost (A pub) qD) :
    let B := pairAttacker p pr cap A j s
    (∀ pub, Within gCost (B pub) (qG+(u*cap-1)+qD)) ∧
    (∀ pub, Within fCost (B pub) (qF+(u*cap-1)+2*qD)) ∧
    (∀ pub, Within decapsCost (B pub) qD) := by
  let P := pke p pr
  let w := wire p
  let scheme := saltedFO (SS:=Field p) P w
  let user := Figure5UserHybrid.reduction scheme cap j A
  have shift := otherSlots j s
  refine ⟨fun pub => ?_,fun pub => ?_,fun pub => ?_⟩
  · have hu := Figure5UserBudget.g_bound P w cap j A qG qD hg hd pub
    have hs := Figure5SlotBudget.g_bound P w pub s (user pub) _ hu
    have count : qG+(u-1)*cap+qD+(cap-1) = qG+(u*cap-1)+qD := by omega
    simpa only [count] using! hs
  · have hu := Figure5UserBudget.f_bound P w cap j A qF qD hf hd pub
    have hs := Figure5SlotBudget.f_bound P w pub s (user pub) _ hu
    have count : qF+(u-1)*cap+2*qD+(cap-1) = qF+(u*cap-1)+2*qD := by omega
    simpa only [count] using! hs
  · exact Figure5SlotBudget.d_bound P w pub s (user pub) qD
      (Figure5UserBudget.d_bound P w cap j A qD hd pub)

def pairBound (p : Profile) (pr : Ietf.Primitives) (cap : ℕ) (A : Attacker p u)
    (qG qF qD : ℕ) (j : Fin u) (s : Fin cap) : ℝ :=
  let g := qG+(u*cap-1)+qD
  let f := qF+(u*cap-1)+2*qD
  oneChallengeBound p pr (pairObserver p pr cap A j s) g f qD + earlierReplayBound p g qD

/-- An individual pair is bounded through the actual one-challenge game,
including adaptive public and decapsulation calls on both sides. -/
theorem pair_gap (p : Profile) (pr : Ietf.Primitives) (cap : ℕ) (A : Attacker p u)
    (qG qF qD : ℕ) (hg : ∀ pub, Within gCost (A pub) qG) (hf : ∀ pub, Within fCost (A pub) qF)
    (hd : ∀ pub, Within decapsCost (A pub) qD) (j : Fin u) (s : Fin cap) :
    Figure5SlotHybrid.gap (saltedFO (pke p pr) (wire p)) 1 (pairAttacker p pr cap A j s) ≤
      pairBound p pr cap A qG qF qD j s := by
  let scheme := saltedFO (SS:=Field p) (pke p pr) (wire p)
  let B := pairAttacker p pr cap A j s
  have e (b : Bool) : Figure5SlotHybrid.branch scheme 1 b B =
      restore b (marked (pke p pr) (wire p) 1 1 B) := by
    rw [← Figure5UserHybrid.game_restore]
    simp only [Figure5SlotHybrid.branch,Figure5SlotHybrid.eval,Figure5UserHybrid.game,Figure5UserHybrid.run_play,scheme]
  obtain ⟨g,f,d⟩ := pair_budgets p pr cap A j s qG qF qD hg hf hd
  change Figure5SlotHybrid.gap scheme 1 B ≤ _
  unfold Figure5SlotHybrid.gap ProbComp.advantage₂'
  rw [e,e]
  exact arbitrary_one_to_base_gap p pr B _ _ qD g f d

private theorem singleton_game {I PK SK C K : Type} {H : OracleSpec I}
    [DecidableEq C] [Fintype K] [Nonempty K] (P : KEM H PK SK C K)
    (cap : ℕ) (b : Bool) (A : Figure5SlotHybrid.Att H PK C K) :
    Figure5UserHybrid.game P 1 cap (fun _ => b) A = Figure5SlotHybrid.branch P cap b A := by
  simp only [Figure5UserHybrid.game,Figure5UserHybrid.run_play,Figure5SlotHybrid.branch,Figure5SlotHybrid.eval]

/-- Raw Figure 5 distinguishing advantage without a completeness premise,
also for adversaries that never request a challenge or abort. -/
theorem multi_to_base_gap (p : Profile) (pr : Ietf.Primitives) (u cap : ℕ) (A : Attacker p u)
    (qG qF qD : ℕ) (hg : ∀ pub, Within gCost (A pub) qG) (hf : ∀ pub, Within fCost (A pub) qF)
    (hd : ∀ pub, Within decapsCost (A pub) qD) :
    |Figure5Public.Pr (runROM (restore false (marked (pke p pr) (wire p) u cap A))) -
     Figure5Public.Pr (runROM (restore true (marked (pke p pr) (wire p) u cap A)))| ≤
      ∑ j : Fin u, ∑ s : Fin cap, pairBound p pr cap A qG qF qD j s := by
  let scheme := saltedFO (SS:=Field p) (pke p pr) (wire p)
  rw [← Figure5UserHybrid.game_restore,← Figure5UserHybrid.game_restore]
  apply (Figure5UserHybrid.raw_bound scheme u cap A).trans
  apply Finset.sum_le_sum
  intro j _
  rw [singleton_game,singleton_game]
  let user := Figure5UserHybrid.reduction scheme cap j A
  apply (Figure5SlotHybrid.raw_bound scheme cap user).trans
  exact Finset.sum_le_sum (fun s _ => pair_gap p pr cap A qG qF qD hg hf hd j s)

/-- Definition 10's normalized advantage for the original Figure 4 KEM. -/
theorem multi_to_base_indCPA (p : Profile) (pr : Ietf.Primitives) (u cap : ℕ) (A : Attacker p u)
    (qG qF qD : ℕ) (hg : ∀ pub, Within gCost (A pub) qG) (hf : ∀ pub, Within fCost (A pub) qF)
    (hd : ∀ pub, Within decapsCost (A pub) qD)
    (ok : probFailure (runROM (indCCA (saltedFO (pke p pr) (wire p)) u cap A)) = 0) :
    indAdvantage (runROM (indCCA (saltedFO (pke p pr) (wire p)) u cap A)) ok ≤
      ∑ j : Fin u, ∑ s : Fin cap, pairBound p pr cap A qG qF qD j s := by
  rw [Figure5Game.normalized]
  exact multi_to_base_gap p pr u cap A qG qF qD hg hf hd

/-- Plaintext-list recovery used by the ordinary base IND test at a given
user and slot. Its inputs are only a public key and a challenge body. -/
def pairList (p : Profile) (pr : Ietf.Primitives) (cap : ℕ) (A : Attacker p u)
    (j : Fin u) (s : Fin cap) : Figure5RevealListIND.Attack (Pub p) (Body p) (Field p) :=
  simList p pr (pairObserver p pr cap A j s)

/-- The common per-pair correction at the effective oracle budgets g,f,d. -/
def pairCorrection (p : Profile) (pr : Ietf.Primitives) (g f d : ℕ) : ℝ :=
  ((g : ℝ)+f)/(2:ℝ)^(8*p.secBytes) +
    (if d = 0 then 0 else (g:ℝ)*seededFailure p pr) +
    (d:ℝ)*atomBound p pr + earlierReplayBound p g d

theorem pairBound_eq (p : Profile) (pr : Ietf.Primitives) (cap : ℕ) (A : Attacker p u)
    (qG qF qD : ℕ) (j : Fin u) (s : Fin cap) :
    let g := qG+(u*cap-1)+qD
    let f := qF+(u*cap-1)+2*qD
    pairBound p pr cap A qG qF qD j s =
      listTestAdv p pr g (pairList p pr cap A j s) + pairCorrection p pr g f qD := by
  simp only [pairBound,oneChallengeBound,pairList,pairCorrection,add_assoc]

/-- All pairs share the same numerical correction. The only
attacker-dependent term is the advantage of the displayed base IND list
test. Empty sums give exactly zero when either count is zero. -/
theorem sum_pairBound (p : Profile) (pr : Ietf.Primitives) (u cap : ℕ) (A : Attacker p u)
    (qG qF qD : ℕ) :
    let g := qG+(u*cap-1)+qD
    let f := qF+(u*cap-1)+2*qD
    (∑ j : Fin u, ∑ s : Fin cap, pairBound p pr cap A qG qF qD j s) =
      (∑ j : Fin u, ∑ s : Fin cap, listTestAdv p pr g (pairList p pr cap A j s)) +
        (u*cap:ℕ)*pairCorrection p pr g f qD := by
  simp only [pairBound_eq,Finset.sum_add_distrib,Finset.sum_const,Finset.card_univ,Fintype.card_fin,
    nsmul_eq_mul,Nat.cast_mul,mul_assoc]

/-- Collected multi-user bound. The base list tests are explicit ordinary
one-key, one-ciphertext FrodoPKE IND-CPA participants. -/
theorem multi_to_base_explicit (p : Profile) (pr : Ietf.Primitives) (u cap : ℕ) (A : Attacker p u)
    (qG qF qD : ℕ) (hg : ∀ pub, Within gCost (A pub) qG) (hf : ∀ pub, Within fCost (A pub) qF)
    (hd : ∀ pub, Within decapsCost (A pub) qD)
    (ok : probFailure (runROM (indCCA (saltedFO (pke p pr) (wire p)) u cap A)) = 0) :
    let N := u*cap
    let g := qG+(N-1)+qD
    let f := qF+(N-1)+2*qD
    indAdvantage (runROM (indCCA (saltedFO (pke p pr) (wire p)) u cap A)) ok ≤
      (∑ j : Fin u, ∑ s : Fin cap, listTestAdv p pr g (pairList p pr cap A j s)) +
        (N:ℝ)*pairCorrection p pr g f qD :=
  (multi_to_base_indCPA p pr u cap A qG qF qD hg hf hd ok).trans_eq (sum_pairBound p pr u cap A qG qF qD)

/-- Without decapsulation the guessing term is the only additive loss.
The source may issue its challenges in any order and stop at any time. -/
theorem multi_no_decapsulation (p : Profile) (pr : Ietf.Primitives) (u cap : ℕ) (A : Attacker p u)
    (qG qF : ℕ) (hg : ∀ pub, Within gCost (A pub) qG) (hf : ∀ pub, Within fCost (A pub) qF)
    (hd : ∀ pub, Within decapsCost (A pub) 0)
    (ok : probFailure (runROM (indCCA (saltedFO (pke p pr) (wire p)) u cap A)) = 0) :
    let N := u*cap
    let g := qG+(N-1)
    let f := qF+(N-1)
    indAdvantage (runROM (indCCA (saltedFO (pke p pr) (wire p)) u cap A)) ok ≤
      (∑ j : Fin u, ∑ s : Fin cap, listTestAdv p pr g (pairList p pr cap A j s)) +
        (N:ℝ)*(((g:ℝ)+f)/(2:ℝ)^(8*p.secBytes)) := by
  have replay (g : ℕ) : earlierReplayBound p g 0 = 0 := by
    unfold earlierReplayBound
    simp only [Nat.cast_zero,zero_div,mul_zero,add_zero]
    exact min_eq_left (by positivity)
  simpa only [pairCorrection,replay,Nat.mul_zero,Nat.add_zero,Nat.cast_zero,if_true,zero_mul,add_zero]
    using multi_to_base_explicit p pr u cap A qG qF 0 hg hf hd ok

end
end Frodo.Security.Figure5Profile

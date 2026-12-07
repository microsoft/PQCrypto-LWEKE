import SecurityProofs.Classical.Figure5.CoeffOneCCA
import SecurityProofs.Classical.Figure5.CoeffPairList
import SecurityProofs.Classical.Figure5.CoeffHybrid
import SecurityProofs.Classical.Figure5.MultiWorst

/-! Classical multi-user CCA security for the seeded Figure 5 KEM with
ideal public coefficient expansion. A single Gaussian base IND tester samples
its target user and challenge slot, then simulates the other keys and slots. -/
namespace Frodo.Security.Figure5CoeffMultiCCA
open Frodo Ietf Games OracleComp USimulation Figure5Profile
open Figure5Expansion (Table tableLaw primitives table4 seedMass exceptionBits)
open Figure5CoeffSim (freeze rowCost gCost fCost dCost)
open Figure5CoeffRecovery (ListProg recover transfer gaussianAdvantage rawSuccess)
open Figure5CoeffHybrid (Att pair)
open Figure5CoeffOneCCA (rows)
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
attribute [local instance] Figure5Profile.bytesSampler
set_option maxHeartbeats 1500000

def frozen (p : Profile) (A : Att p u) (T : Table p) : Attacker p u :=
  fun pub => freeze (rows p T) (A pub)

def game (p : Profile) (base : Primitives) (u c : ℕ) (A : Att p u) :=
  Figure5MixtureSecurity.game (tableLaw p) p (primitives p base) u c (frozen p A)

def pairListProgram (p : Profile) (base : Primitives) (c : ℕ) (A : Att p u)
    (j : Fin u) (s : Fin c) : ListProg p :=
  Figure5CoeffOneCCA.list p base (pair p base c A j s)

def list (p : Profile) (base : Primitives) (u c : ℕ) [NeZero u] [NeZero c] (A : Att p u) :
    ListProg p :=
  Figure5CoeffPairList.mix p u c (pairListProgram p base c A)

theorem fixed_pair_recovery (p : Profile) (base : Primitives) (T : Table p) (c : ℕ)
    (A : Att p u) (j : Fin u) (s : Fin c) (g : ℕ) :
    NoiseTape.fixed (rows p T) (recover p base g (pairListProgram p base c A j s)) =
      Figure5RevealListIND.recover g (pke p (primitives p base T))
        (pairList p (primitives p base T) c (frozen p A T) j s) := by
  rw [pairListProgram,Figure5CoeffOneCCA.fixed_recovery]
  have e : Figure5CoeffOneCCA.frozen p (pair p base c A j s) T =
      pairAttacker p (primitives p base T) c (frozen p A T) j s := by
    funext pub
    have h := Figure5CoeffHybrid.fixed_pair p base (rows p T) c A j s pub
    rw [show Figure5CoeffPKE.frozen p base (rows p T) = _ from Figure5CoeffPKE.frozen_raw p base T] at h
    exact h
  rw [e]
  rfl

/-- Count every coefficient query on the sampled user-slot path. The simulator
may scan up to g G₂ records per forwarded decapsulation. -/
theorem list_budget (p : Profile) (base : Primitives) (u c : ℕ) [NeZero u] [NeZero c] (A : Att p u)
    (k e q qG d : ℕ) (hq : ∀ pub, Within (rowCost k e) (A pub) q)
    (hg : ∀ pub, Within gCost (A pub) qG) (hd : ∀ pub, Within dCost (A pub) d)
    (pk : Pub p) (body : Body p) :
    Within (NoiseTape.weight k e) (list p base u c A pk body)
      (q + k*(u-1) + e*(u*c-1) + e*d + d*(qG+(u*c-1)+d)*e) := by
  apply Figure5CoeffPairList.mix_budget
  intro j s
  exact Figure5CoeffOneCCA.list_budget p base _ pk body k e _ _ d
    (Figure5CoeffHybrid.row_bound p base c A j s k e q d hq hd)
    (Figure5CoeffHybrid.g_bound p base c A j s qG d hg hd)
    (Figure5CoeffHybrid.d_bound p base c A j s d hd)

theorem row_budgets (p : Profile) (base : Primitives) (u c : ℕ) [NeZero u] [NeZero c] (A : Att p u)
    (qG d qK qE : ℕ) (hg : ∀ pub, Within gCost (A pub) qG) (hd : ∀ pub, Within dCost (A pub) d)
    (hk : ∀ pub, Within (rowCost 1 0) (A pub) qK) (he : ∀ pub, Within (rowCost 0 1) (A pub) qE) :
    let N := u*c
    let g := qG+(N-1)+d
    (∀ pk body, Within (NoiseTape.weight 1 0) (list p base u c A pk body) (qK+(u-1))) ∧
    (∀ pk body, Within (NoiseTape.weight 0 1) (list p base u c A pk body) (qE+(N-1)+d+d*g)) := by
  constructor <;> intro pk body
  · simpa only [Nat.one_mul,Nat.zero_mul,Nat.mul_zero,Nat.add_zero] using
      list_budget p base u c A 1 0 qK qG d hk hg hd pk body
  · simpa only [Nat.one_mul,Nat.zero_mul,Nat.mul_one,Nat.add_zero] using
      list_budget p base u c A 0 1 qE qG d he hg hd pk body

/-- The same random pair is used throughout one list-recovery test, with
one IETF coefficient table shared by all participants. -/
theorem raw_multi (p : Profile) (base : Primitives) (u c : ℕ) [NeZero u] [NeZero c] (A : Att p u)
    (qG qF d : ℕ) (hg : ∀ pub, Within gCost (A pub) qG)
    (hf : ∀ pub, Within fCost (A pub) qF) (hd : ∀ pub, Within dCost (A pub) d)
    (ok : game p base u c A none = 0) :
    let N := u*c
    let g := qG+(N-1)+d
    let f := qF+(N-1)+2*d
    Figure5MixtureSecurity.advantage (game p base u c A) ok ≤
      (N:ℝ)*(rawSuccess p base g (list p base u c A) + searchCorrection p g f d (table4 p) (seedMass p)) +
        (if d=0 then 0 else 1/(2:ℝ)^exceptionBits p) := by
  let N := u*c
  let g := qG+(N-1)+d
  let f := qF+(N-1)+2*d
  let B := list p base u c A
  let H := fun T => NoiseTape.fixed (rows p T) (recover p base g B)
  have src := Figure5Expansion.ideal_of_recovery p base u c (frozen p A) H g f d ok (by
    intro T legal a nn cap
    have point := multi_search p (primitives p base T) u c (frozen p A T) qG qF d
      (fun pub => Figure5CoeffForm.freeze_budget (rows p T) _ gCost qG (hg pub))
      (fun pub => Figure5CoeffForm.freeze_budget (rows p T) _ fCost qF (hf pub))
      (fun pub => Figure5CoeffForm.freeze_budget (rows p T) _ dCost d (hd pub)) legal a nn cap
    have mix := Figure5CoeffPairList.fixed_sum p base (rows p T) u c g (pairListProgram p base c A)
    simp_rw [fixed_pair_recovery] at mix
    change (∑ j, ∑ s, searchAdvantage (Figure5RevealListIND.recover g _ (pairList p _ c _ j s))) =
      (N:ℝ)*NoiseMixture.atom (H T) at mix
    change _ ≤ (∑ j, ∑ s, searchAdvantage (Figure5RevealListIND.recover g _ (pairList p _ c _ j s))) +
      (N:ℝ)*searchCorrection p g f d _ a at point
    rwa [mix,←mul_add] at point)
  have nonempty : u*c ≠ 0 := mul_ne_zero (NeZero.ne u) (NeZero.ne c)
  simpa only [game,B,H,rawSuccess,rows,nonempty,false_or] using! src

/-- For positive caps, transfer one rare recovery event, then reduce it
to one ordinary left-or-right IND challenge under the new expansion law. -/
theorem gaussian_multi (p : Profile) (base : Primitives) (u c : ℕ) [NeZero u] [NeZero c] (A : Att p u)
    (qG qF d qK qE : ℕ) (hg : ∀ pub, Within gCost (A pub) qG)
    (hf : ∀ pub, Within fCost (A pub) qF) (hd : ∀ pub, Within dCost (A pub) d)
    (hk : ∀ pub, Within (rowCost 1 0) (A pub) qK) (he : ∀ pub, Within (rowCost 0 1) (A pub) qE)
    (ok : game p base u c A none = 0) :
    let N := u*c
    let g := qG+(N-1)+d
    let f := qF+(N-1)+2*d
    let K := 1+(qK+(u-1))
    let E := 1+(qE+(N-1)+d+d*g)
    Figure5MixtureSecurity.advantage (game p base u c A) ok ≤
      (N:ℝ)*(transfer p K E (min 1 (gaussianAdvantage p base g (list p base u c A) +
        (g:ℝ)/(2:ℝ)^(8*p.secBytes))) + searchCorrection p g f d (table4 p) (seedMass p)) +
        (if d=0 then 0 else 1/(2:ℝ)^exceptionBits p) := by
  let N := u*c
  let g := qG+(N-1)+d
  let B := list p base u c A
  have law := Figure5CoeffRecovery.gaussian_bound p base g B (qK+(u-1)) (qE+(N-1)+d+d*g)
    (row_budgets p base u c A qG d qK qE hg hd hk he).1 (row_budgets p base u c A qG d qK qE hg hd hk he).2
  exact (raw_multi p base u c A qG qF d hg hf hd ok).trans
    (add_le_add_left (mul_le_mul_of_nonneg_left (add_le_add_left law _) (Nat.cast_nonneg _)) _)

/-- Empty challenge sets have exactly zero advantage. -/
theorem empty (p : Profile) (base : Primitives) (u c : ℕ) (A : Att p u)
    (ok : game p base u c A none = 0) (no : u=0 ∨ c=0) :
    Figure5MixtureSecurity.advantage (game p base u c A) ok = 0 := by
  apply le_antisymm _ (mul_nonneg (by norm_num) (abs_nonneg _))
  let source := fun T => runROM (indCCA (saltedFO (pke p (primitives p base T)) (wire p)) u c (frozen p A T))
  have h := Figure5MixtureSecurity.normalized_le (tableLaw p) source ok (fun _ => 0) (by
    intro T hT
    exact (multi_empty p (primitives p base T) u c (frozen p A T) _ no).le)
  simpa only [Figure5MixtureSecurity.const_mean] using! h

end
end Frodo.Security.Figure5CoeffMultiCCA

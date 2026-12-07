import SecurityProofs.Classical.Figure5.CoeffForm
import SecurityProofs.Classical.Figure5.CoeffListSim
import SecurityProofs.Classical.Figure5.CoeffRecovery
import SecurityProofs.Classical.Figure5.SearchIdeal

/-! One receiver and one challenge, with public access to the same tagged
coefficient rows used by the challenger. The recovery probability undergoes
the change of noise law before it is bounded by a Gaussian IND-CPA test. -/
namespace Frodo.Security.Figure5CoeffOneCCA
open Frodo Ietf Games OracleComp Figure5Profile USimulation
open Figure5Expansion (Table tableLaw primitives table4 seedMass exceptionBits)
open Figure5CoeffSim (freeze rowCost gCost fCost dCost)
open Figure5CoeffRecovery (recover gaussianAdvantage transfer rawSuccess)
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
attribute [local instance] Figure5Profile.bytesSampler
set_option maxHeartbeats 1500000

def rows (p : Profile) (T : Table p) : NoiseTape.Tables p :=
  fun d s => AdaptiveNoise.readSlots p d (T d s)

def frozen (p : Profile) (A : Figure5CoeffForm.Attacker p) (T : Table p) : Attacker p 1 :=
  fun pub => freeze (rows p T) (A pub)

/-- The ideal Figure 4 source experiment samples one raw table shared by the
seeded PKE and by every direct expansion request of the participant. -/
def game (p : Profile) (base : Primitives) (A : Figure5CoeffForm.Attacker p) : PMF (Option Bool) :=
  Figure5MixtureSecurity.game (tableLaw p) p (primitives p base) 1 1 (frozen p A)

def list (p : Profile) (base : Primitives) (A : Figure5CoeffForm.Attacker p) :
    Figure5CoeffRecovery.ListProg p :=
  Figure5CoeffList.simList p base (Figure5CoeffForm.observer p A)

theorem fixed_list (p : Profile) (base : Primitives) (T : Table p) (A : Figure5CoeffForm.Attacker p)
    (pk : Pub p) (body : Body p) :
    NoiseTape.fixed (rows p T) (list p base A pk body) =
      simList p (primitives p base T)
        (Figure5MaskReplay.observer (Figure5OneChallengeForm.pre (frozen p A T))
          (Figure5OneChallengeForm.post (frozen p A T))) pk body := by
  unfold list rows frozen
  rw [Figure5CoeffList.fixed_simList_raw]
  simp only [Figure5CoeffForm.fixed_observer]
  rfl

theorem fixed_recovery (p : Profile) (base : Primitives) (T : Table p) (A : Figure5CoeffForm.Attacker p)
    (g : ℕ) :
    NoiseTape.fixed (rows p T) (recover p base g (list p base A)) =
      Figure5RevealListIND.recover g (pke p (primitives p base T))
        (simList p (primitives p base T)
          (Figure5MaskReplay.observer (Figure5OneChallengeForm.pre (frozen p A T))
            (Figure5OneChallengeForm.post (frozen p A T)))) := by
  rw [Figure5CoeffRecovery.fixed_recover]
  simp only [fixed_list]
  rw [show Figure5CoeffPKE.frozen p base (rows p T) = _ from Figure5CoeffPKE.frozen_raw p base T]

theorem list_budget (p : Profile) (base : Primitives) (A : Figure5CoeffForm.Attacker p) (pk : Pub p)
    (body : Body p) (k e q g d : ℕ) (hq : ∀ pub, Within (rowCost k e) (A pub) q)
    (hg : ∀ pub, Within gCost (A pub) g) (hd : ∀ pub, Within dCost (A pub) d) :
    Within (NoiseTape.weight k e) (list p base A pk body) (q+d*g*e) :=
  Figure5CoeffList.simList_budget p base _ pk body k e q g d
    (Figure5CoeffForm.budget p A _ q hq pk) (Figure5CoeffForm.budget p A _ g hg pk)
    (Figure5CoeffForm.budget p A _ d hd pk)

theorem row_budgets (p : Profile) (base : Primitives) (A : Figure5CoeffForm.Attacker p) (g d k e : ℕ)
    (hg : ∀ pub, Within gCost (A pub) g) (hd : ∀ pub, Within dCost (A pub) d)
    (hk : ∀ pub, Within (rowCost 1 0) (A pub) k) (he : ∀ pub, Within (rowCost 0 1) (A pub) e) :
    (∀ pk body, Within (NoiseTape.weight 1 0) (list p base A pk body) k) ∧
    (∀ pk body, Within (NoiseTape.weight 0 1) (list p base A pk body) (e+d*g)) := by
  constructor <;> intro pk body
  · simpa only [Nat.mul_zero,Nat.add_zero] using list_budget p base A pk body 1 0 k g d hk hg hd
  · simpa only [Nat.mul_one] using list_budget p base A pk body 0 1 e g d he hg hd

/-- Stop at successful recovery of the hidden plaintext under the IETF
coefficient law, before choosing a Gaussian base game. -/
theorem raw_one (p : Profile) (base : Primitives) (A : Figure5CoeffForm.Attacker p) (g f d : ℕ)
    (hg : ∀ pub, Within gCost (A pub) g) (hf : ∀ pub, Within fCost (A pub) f)
    (hd : ∀ pub, Within dCost (A pub) d)
    (ok : game p base A none = 0) :
    Figure5MixtureSecurity.advantage (game p base A) ok ≤ rawSuccess p base g (list p base A) +
      searchCorrection p g f d (table4 p) (seedMass p) +
      (if d=0 then 0 else 1/(2:ℝ)^exceptionBits p) := by
  let H := fun T => NoiseTape.fixed (rows p T) (recover p base g (list p base A))
  have src := Figure5Expansion.ideal_of_recovery p base 1 1 (frozen p A) H g f d ok (by
    intro T legal a nn cap
    have point := Figure5Profile.one_search p (primitives p base T) (frozen p A T) g f d
      (fun pub => Figure5CoeffForm.freeze_budget (rows p T) _ gCost g (hg pub))
      (fun pub => Figure5CoeffForm.freeze_budget (rows p T) _ fCost f (hf pub))
      (fun pub => Figure5CoeffForm.freeze_budget (rows p T) _ dCost d (hd pub)) legal a nn cap
    rw [show H T = _ from fixed_recovery p base T A g]
    simpa only [Nat.one_mul,Nat.cast_one,one_mul] using! point)
  simpa only [game,H,rawSuccess,rows,Nat.one_mul,Nat.cast_one,one_mul,Nat.one_ne_zero,false_or] using! src

/-- Reduction from the salted Figure 4 IND-CCA game to a shared-oracle
rounded-Gaussian IND-CPA game. The concrete tester spends one key and one
encryption row for its challenge. The simulated decapsulations can also
inspect up to d*g encryption rows beyond the participant's own reads. -/
theorem gaussian_one (p : Profile) (base : Primitives) (A : Figure5CoeffForm.Attacker p) (g f d k e : ℕ)
    (hg : ∀ pub, Within gCost (A pub) g) (hf : ∀ pub, Within fCost (A pub) f)
    (hd : ∀ pub, Within dCost (A pub) d)
    (hk : ∀ pub, Within (rowCost 1 0) (A pub) k) (he : ∀ pub, Within (rowCost 0 1) (A pub) e)
    (ok : game p base A none = 0) :
    Figure5MixtureSecurity.advantage (game p base A) ok ≤
      transfer p (1+k) (1+(e+d*g))
        (min 1 (gaussianAdvantage p base g (list p base A) + (g:ℝ)/(2:ℝ)^(8*p.secBytes))) +
      searchCorrection p g f d (table4 p) (seedMass p) +
      (if d=0 then 0 else 1/(2:ℝ)^exceptionBits p) := by
  have changeLaw := Figure5CoeffRecovery.gaussian_bound p base g (list p base A) k (e+d*g)
    (row_budgets p base A g d k e hg hd hk he).1 (row_budgets p base A g d k e hg hd hk he).2
  exact (raw_one p base A g f d hg hf hd ok).trans (add_le_add_left (add_le_add_left changeLaw _) _)

end
end Frodo.Security.Figure5CoeffOneCCA

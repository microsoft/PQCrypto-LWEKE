import SecurityProofs.Classical.Figure5.GatedGenCCA

/-! One user and one challenge conditioned on the actual success probability
of the true-message list experiment. This form permits padding only after
the change of coefficient law and keeps the source query budgets exact. -/
namespace Frodo.Security.Figure5OneTrue
open Frodo Ietf Games OracleComp USimulation Figure5Profile
open Figure5CoeffSim (rowCost gCost fCost dCost)
open Figure5CoeffRecovery (ListProg transfer rawSuccess)
open Figure5MixtureSecurity (mean mean_add mean_scale mean_mono const_mean)
open Figure5Expansion (table4 seedMass exceptionBits)
open Figure5CoeffHybrid (Att)
open Frodo.KEM (Profile)
open scoped Classical ENNReal
open Figure5FreshSetup (game)
open private Figure5FreshSetup.atom_mean Figure5FreshSetup.mixed_source from SecurityProofs.Classical.Figure5.FreshSetup
noncomputable section
variable {T : Type} [Fintype T]

private theorem mean_bound (π : PMF T) (p : Profile) (base : T → Primitives) (g : ℕ) (B : T → ListProg p)
    (k e : ℕ) (hk : ∀ t pk c, Within (NoiseTape.weight 1 0) (B t pk c) k)
    (he : ∀ t pk c, Within (NoiseTape.weight 0 1) (B t pk c) e) (ε : ℝ)
    (est : ((π.bind fun t => Figure5FreshPKE.freshBranch p (base t)
      (NoiseOWGaussian.law (NoiseOWGaussian.scale p)) g (B t) true) (some true)).toReal ≤ ε+(g:ℝ)/(2:ℝ)^(8*p.secBytes)) :
    mean π (fun t => rawSuccess p (base t) g (B t)) ≤ transfer p (1+k) (1+e)
      (min 1 (ε + (g:ℝ)/(2:ℝ)^(8*p.secBytes) + ((k:ℝ)+e)/(2:ℝ)^(8*p.seedSEBytes))) := by
  let μ := NoiseOWGaussian.law (NoiseOWGaussian.scale p)
  let a := fun b t => ((Figure5FreshPKE.freshBranch p (base t) μ g (B t) b) (some true)).toReal
  let guess := (g:ℝ)/(2:ℝ)^(8*p.secBytes)
  let hidden := ((k:ℝ)+e)/(2:ℝ)^(8*p.seedSEBytes)
  let v := fun t => min 1 (a true t + hidden)
  have nonneg (t) : 0 ≤ v t := le_min zero_le_one (add_nonneg ENNReal.toReal_nonneg (by dsimp [hidden]; positivity))
  have point (t) : rawSuccess p (base t) g (B t) ≤ transfer p (1+k) (1+e) (v t) :=
    Figure5FreshBridge.raw_to_branch p (base t) g (B t) k e (hk t) (he t)
  apply (mean_mono π (fun t _ => point t)).trans
  apply (Figure5FreshJensen.mean_transfer p (1+k) (1+e) π v nonneg).trans
  have nn : 0 ≤ mean π v := by
    unfold mean; exact Finset.sum_nonneg (fun t _ => mul_nonneg ENNReal.toReal_nonneg (nonneg t))
  apply Figure5FreshJensen.transfer_mono p (1+k) (1+e) nn
  apply le_min
  · exact (mean_mono π (fun t _ => min_le_left _ _)).trans_eq (const_mean π 1)
  · have hh := mean_mono π (fun t _ => (min_le_right 1 (a true t + hidden)))
    rw [mean_add,const_mean] at hh
    rw [Figure5FreshSetup.atom_mean] at est
    exact hh.trans (add_le_add_left est hidden)

theorem one (π : PMF T) (p : Profile) (base : T → Primitives) (A : T → Att p 1) (g f d k e : ℕ)
    (hg : ∀ t pub, Within gCost (A t pub) g) (hf : ∀ t pub, Within fCost (A t pub) f)
    (hd : ∀ t pub, Within dCost (A t pub) d)
    (hk : ∀ t pub, Within (rowCost 1 0) (A t pub) k) (he : ∀ t pub, Within (rowCost 0 1) (A t pub) e)
    (ok : game π p base 1 1 A none = 0) (ε : ℝ)
    (est : ((π.bind fun t => Figure5FreshPKE.freshBranch p (base t)
      (NoiseOWGaussian.law (NoiseOWGaussian.scale p)) g (Figure5CoeffOneCCA.list p (base t) (A t)) true)
      (some true)).toReal ≤ ε+(g:ℝ)/(2:ℝ)^(8*p.secBytes)) :
    Figure5MixtureSecurity.advantage (game π p base 1 1 A) ok ≤
      Figure5FreshLWE.bound p 1 g f d k (e+d*g) ε := by
  let E := e+d*g
  let B := fun t => Figure5CoeffOneCCA.list p (base t) (A t)
  let s := searchCorrection p g f d (table4 p) (seedMass p)
  let j := if d=0 then (0:ℝ) else 1/(2:ℝ)^exceptionBits p
  let R := fun t => rawSuccess p (base t) g (B t)
  have source : Figure5MixtureSecurity.advantage (game π p base 1 1 A) ok ≤ mean π (fun t => R t+s+j) :=
    Figure5FreshSetup.mixed_source π _ ok _ (fun t ht => Figure5CoeffOneCCA.raw_one p (base t) (A t) g f d (hg t) (hf t) (hd t) ht)
  rw [mean_add,mean_add,const_mean,const_mean] at source
  have move := mean_bound π p base g B k E
    (fun t pk c => by simpa only [Nat.mul_zero,Nat.add_zero] using
      Figure5CoeffOneCCA.list_budget p (base t) (A t) pk c 1 0 k g d (hk t) (hg t) (hd t))
    (fun t pk c => by simpa only [Nat.mul_one] using
      Figure5CoeffOneCCA.list_budget p (base t) (A t) pk c 0 1 e g d (he t) (hg t) (hd t)) ε est
  simpa only [Figure5FreshLWE.bound,Nat.cast_one,one_mul] using source.trans (add_le_add_left (add_le_add_left move s) j)

end
end Frodo.Security.Figure5OneTrue

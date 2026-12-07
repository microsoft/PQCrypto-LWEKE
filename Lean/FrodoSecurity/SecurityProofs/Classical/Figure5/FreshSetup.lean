import SecurityProofs.Classical.Figure5.CoeffMultiCCA
import SecurityProofs.Classical.Figure5.FreshBridge

/-! A finite independent public setup is sampled once. Average the signed
fresh-noise message test over that setup before taking its IND advantage. -/
namespace Frodo.Security.Figure5FreshSetup
open Frodo Ietf Games OracleComp USimulation Figure5Profile
open Figure5CoeffSim (rowCost gCost fCost dCost)
open Figure5CoeffRecovery (ListProg transfer rawSuccess)
open Figure5MixtureSecurity (mean mean_add mean_scale mean_mono const_mean)
open Figure5Expansion (table4 seedMass exceptionBits)
open Figure5CoeffHybrid (Att)
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
variable {T : Type} [Fintype T]

def game (π : PMF T) (p : Profile) (base : T → Primitives) (u c : ℕ) (A : T → Att p u) :=
  π.bind (fun t => Figure5CoeffMultiCCA.game p (base t) u c (A t))

def mixedAdv (π : PMF T) (p : Profile) (base : T → Primitives) (g : ℕ) (B : T → ListProg p) : ℝ :=
  let μ := NoiseOWGaussian.law (NoiseOWGaussian.scale p)
  let law := fun b => π.bind (fun t => Figure5FreshPKE.freshBranch p (base t) μ g (B t) b)
  |(law true (some true)).toReal - (law false (some true)).toReal|

private theorem atom_mean {X : Type} (π : PMF T) (F : T → PMF X) (x : X) :
    ((π.bind F) x).toReal = mean π (fun t => (F t x).toReal) := by
  rw [PMF.bind_apply,tsum_fintype,ENNReal.toReal_sum (fun t _ => ENNReal.mul_ne_top (π.apply_ne_top _) ((F t).apply_ne_top _))]
  simp only [mean,ENNReal.toReal_mul]

private theorem mixed_source (π : PMF T) (F : T → PMF (Option Bool)) (ok : (π.bind F) none = 0)
    (R : T → ℝ) (point : ∀ t (legal : F t none = 0), Figure5MixtureSecurity.advantage (F t) legal ≤ R t) :
    Figure5MixtureSecurity.advantage (π.bind F) ok ≤ mean π R := by
  let x := fun t => (F t (some true)).toReal - 1/2
  have eq : mean π x = ((π.bind F) (some true)).toReal - 1/2 := by
    simp only [x,sub_eq_add_neg,mean_add,const_mean,atom_mean]
  have tri : |mean π x| ≤ mean π (fun t => |x t|) := by
    unfold mean
    simpa only [abs_mul,abs_of_nonneg ENNReal.toReal_nonneg] using
      Finset.abs_sum_le_sum_abs (fun t : T => (π t).toReal * x t) Finset.univ
  rw [Figure5MixtureSecurity.advantage,← eq]
  apply (mul_le_mul_of_nonneg_left tri (by norm_num : (0:ℝ) ≤ 2)).trans
  rw [← mean_scale]
  apply mean_mono
  intro t ht
  have law := ok
  rw [PMF.bind_apply] at law
  exact point t ((mul_eq_zero.mp (ENNReal.tsum_eq_zero.mp law t)).resolve_left ht)

/-- A common raw-table search success is averaged after its noise-law
transfer. The concavity of the transfer and the false-branch guessing bound
then give a *single* normalized IND advantage under the mixed setup. -/
theorem mean_raw_bound (π : PMF T) (p : Profile) (base : T → Primitives) (g : ℕ) (B : T → ListProg p)
    (k e : ℕ) (hk : ∀ t pk c, Within (NoiseTape.weight 1 0) (B t pk c) k)
    (he : ∀ t pk c, Within (NoiseTape.weight 0 1) (B t pk c) e) :
    mean π (fun t => rawSuccess p (base t) g (B t)) ≤ transfer p (1+k) (1+e)
      (min 1 (mixedAdv π p base g B + (g:ℝ)/(2:ℝ)^(8*p.secBytes) + ((k:ℝ)+e)/(2:ℝ)^(8*p.seedSEBytes))) := by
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
    have dummy := mean_mono π (fun t _ => Figure5FreshPKE.fresh_dummy p (base t) μ g (B t))
    change mean π (a false) ≤ mean π (fun _ => guess) at dummy
    rw [const_mean] at dummy
    have signed := le_abs_self (mean π (a true) - mean π (a false))
    have adv : mixedAdv π p base g B = |mean π (a true) - mean π (a false)| := by
      simp only [mixedAdv,atom_mean,a,μ]
    rw [adv]
    change mean π v ≤ _ + guess + hidden
    change mean π v ≤ mean π (a true) + hidden at hh
    linarith

/-- Mixed multi-user CCA bound for any positive user count and challenge
cap. All setup choices are averaged before measuring the fresh IND gap. -/
theorem bound (π : PMF T) (p : Profile) (base : T → Primitives) (u c : ℕ) [NeZero u] [NeZero c]
    (A : T → Att p u) (qG qF d qK qE : ℕ)
    (hg : ∀ t pub, Within gCost (A t pub) qG) (hf : ∀ t pub, Within fCost (A t pub) qF)
    (hd : ∀ t pub, Within dCost (A t pub) d)
    (hk : ∀ t pub, Within (rowCost 1 0) (A t pub) qK) (he : ∀ t pub, Within (rowCost 0 1) (A t pub) qE)
    (ok : game π p base u c A none = 0) :
    let N := u*c
    let g := qG+(N-1)+d
    let f := qF+(N-1)+2*d
    let k := qK+(u-1)
    let e := qE+(N-1)+d+d*g
    let B := fun t => Figure5CoeffMultiCCA.list p (base t) u c (A t)
    Figure5MixtureSecurity.advantage (game π p base u c A) ok ≤
      (N:ℝ)*(transfer p (1+k) (1+e) (min 1 (mixedAdv π p base g B + (g:ℝ)/(2:ℝ)^(8*p.secBytes) +
        ((k:ℝ)+e)/(2:ℝ)^(8*p.seedSEBytes))) + searchCorrection p g f d (table4 p) (seedMass p)) +
      (if d=0 then 0 else 1/(2:ℝ)^exceptionBits p) := by
  let N := u*c
  let g := qG+(N-1)+d
  let f := qF+(N-1)+2*d
  let k := qK+(u-1)
  let e := qE+(N-1)+d+d*g
  let B := fun t => Figure5CoeffMultiCCA.list p (base t) u c (A t)
  let s := searchCorrection p g f d (table4 p) (seedMass p)
  let j := if d=0 then (0:ℝ) else 1/(2:ℝ)^exceptionBits p
  let R := fun t => rawSuccess p (base t) g (B t)
  have source : Figure5MixtureSecurity.advantage (game π p base u c A) ok ≤
      mean π (fun t => (N:ℝ)*(R t+s)+j) := mixed_source π _ ok _ (fun t ht =>
        Figure5CoeffMultiCCA.raw_multi p (base t) u c (A t) qG qF d (hg t) (hf t) (hd t) ht)
  rw [mean_add,mean_scale,mean_add,const_mean,const_mean] at source
  have rows (t : T) := Figure5CoeffMultiCCA.row_budgets p (base t) u c (A t) qG d qK qE (hg t) (hd t) (hk t) (he t)
  have transfer := mean_raw_bound π p base g B k e (fun t => (rows t).1) (fun t => (rows t).2)
  exact source.trans (add_le_add_left (mul_le_mul_of_nonneg_left (add_le_add_left transfer s) (Nat.cast_nonneg N)) j)

/-- One user and one challenge keep the original transform-query budgets.
Only the list scan for a simulated decapsulation adds encryption-row reads. -/
theorem one (π : PMF T) (p : Profile) (base : T → Primitives) (A : T → Att p 1) (g f d k e : ℕ)
    (hg : ∀ t pub, Within gCost (A t pub) g) (hf : ∀ t pub, Within fCost (A t pub) f)
    (hd : ∀ t pub, Within dCost (A t pub) d)
    (hk : ∀ t pub, Within (rowCost 1 0) (A t pub) k) (he : ∀ t pub, Within (rowCost 0 1) (A t pub) e)
    (ok : game π p base 1 1 A none = 0) :
    let E := e+d*g
    let B := fun t => Figure5CoeffOneCCA.list p (base t) (A t)
    Figure5MixtureSecurity.advantage (game π p base 1 1 A) ok ≤
      transfer p (1+k) (1+E) (min 1 (mixedAdv π p base g B + (g:ℝ)/(2:ℝ)^(8*p.secBytes) +
        ((k:ℝ)+E)/(2:ℝ)^(8*p.seedSEBytes))) + searchCorrection p g f d (table4 p) (seedMass p) +
      (if d=0 then 0 else 1/(2:ℝ)^exceptionBits p) := by
  let E := e+d*g
  let B := fun t => Figure5CoeffOneCCA.list p (base t) (A t)
  let s := searchCorrection p g f d (table4 p) (seedMass p)
  let j := if d=0 then (0:ℝ) else 1/(2:ℝ)^exceptionBits p
  let R := fun t => rawSuccess p (base t) g (B t)
  have source : Figure5MixtureSecurity.advantage (game π p base 1 1 A) ok ≤ mean π (fun t => R t+s+j) :=
    mixed_source π _ ok _ (fun t ht => Figure5CoeffOneCCA.raw_one p (base t) (A t) g f d (hg t) (hf t) (hd t) ht)
  rw [mean_add,mean_add,const_mean,const_mean] at source
  have move := mean_raw_bound π p base g B k E
    (fun t pk c => by simpa only [Nat.mul_zero,Nat.add_zero] using
      Figure5CoeffOneCCA.list_budget p (base t) (A t) pk c 1 0 k g d (hk t) (hg t) (hd t))
    (fun t pk c => by simpa only [Nat.mul_one] using
      Figure5CoeffOneCCA.list_budget p (base t) (A t) pk c 0 1 e g d (he t) (hg t) (hd t))
  exact source.trans (add_le_add_left (add_le_add_left move s) j)

/-- With no challenge slots, every legal mixed-setup CCA game has zero
advantage, including when there are no users. -/
theorem empty (π : PMF T) (p : Profile) (base : T → Primitives) (u c : ℕ) (A : T → Att p u)
    (ok : game π p base u c A none = 0) (no : u*c = 0) :
    Figure5MixtureSecurity.advantage (game π p base u c A) ok = 0 := by
  apply le_antisymm _ (mul_nonneg (by norm_num) (abs_nonneg _))
  apply (mixed_source π _ ok (fun _ => 0) (fun t ht =>
    (Figure5CoeffMultiCCA.empty p (base t) u c (A t) ht (Nat.mul_eq_zero.mp no)).le)).trans_eq
  exact const_mean π 0

end
end Frodo.Security.Figure5FreshSetup

import SecurityProofs.Classical.Figure5.CoeffMultiCCA
import SecurityProofs.Classical.Figure5.FreshBridge

/-! Classical security of the Figure 5 transform relative to ordinary
single-challenge IND-CPA for FrodoPKE with fresh rounded-Gaussian noise.
Only a query at a hidden key or encryption seed can distinguish a shared
Gaussian row from the independently drawn row in this comparison. -/
namespace Frodo.Security.Figure5FreshCCA
open Frodo Ietf Games OracleComp USimulation Figure5Profile
open Figure5Expansion (table4 seedMass exceptionBits)
open Figure5CoeffSim (rowCost gCost fCost dCost)
open Figure5CoeffRecovery (transfer)
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section

/-- One receiver, one challenge, and an arbitrary ordering of the source
queries. The list tester can make up to k key-row reads and e+d*g
encryption-row reads; only these reads contribute to hidden-seed guessing. -/
theorem fresh_one (p : Profile) (base : Primitives) (A : Figure5CoeffForm.Attacker p) (g f d k e : ℕ)
    (hg : ∀ pub, Within gCost (A pub) g) (hf : ∀ pub, Within fCost (A pub) f)
    (hd : ∀ pub, Within dCost (A pub) d)
    (hk : ∀ pub, Within (rowCost 1 0) (A pub) k) (he : ∀ pub, Within (rowCost 0 1) (A pub) e)
    (ok : Figure5CoeffOneCCA.game p base A none = 0) :
    let E := e+d*g
    let μ := NoiseOWGaussian.law (NoiseOWGaussian.scale p)
    Figure5MixtureSecurity.advantage (Figure5CoeffOneCCA.game p base A) ok ≤
      transfer p (1+k) (1+E) (min 1
        (Figure5FreshPKE.advantage p base μ g (Figure5CoeffOneCCA.list p base A) +
         (g:ℝ)/(2:ℝ)^(8*p.secBytes) + ((k:ℝ)+E)/(2:ℝ)^(8*p.seedSEBytes))) +
      searchCorrection p g f d (table4 p) (seedMass p) +
      (if d=0 then 0 else 1/(2:ℝ)^exceptionBits p) := by
  obtain ⟨key,enc⟩ := Figure5CoeffOneCCA.row_budgets p base A g d k e hg hd hk he
  have law := Figure5FreshBridge.raw_bound p base g (Figure5CoeffOneCCA.list p base A) k (e+d*g) key enc
  exact (Figure5CoeffOneCCA.raw_one p base A g f d hg hf hd ok).trans
    (add_le_add_left (add_le_add_left law _) _)

/-- For positive user and slot caps, one ordinary IND-CPA participant
chooses a random target pair. K and E count its own row reads, including
the software simulation of all non-target keys and slots. -/
theorem fresh_multi (p : Profile) (base : Primitives) (u c : ℕ) [NeZero u] [NeZero c]
    (A : Figure5CoeffHybrid.Att p u) (qG qF d qK qE : ℕ) (hg : ∀ pub, Within gCost (A pub) qG)
    (hf : ∀ pub, Within fCost (A pub) qF) (hd : ∀ pub, Within dCost (A pub) d)
    (hk : ∀ pub, Within (rowCost 1 0) (A pub) qK) (he : ∀ pub, Within (rowCost 0 1) (A pub) qE)
    (ok : Figure5CoeffMultiCCA.game p base u c A none = 0) :
    let N := u*c
    let g := qG+(N-1)+d
    let f := qF+(N-1)+2*d
    let K := qK+(u-1)
    let E := qE+(N-1)+d+d*g
    let μ := NoiseOWGaussian.law (NoiseOWGaussian.scale p)
    Figure5MixtureSecurity.advantage (Figure5CoeffMultiCCA.game p base u c A) ok ≤
      (N:ℝ)*(transfer p (1+K) (1+E) (min 1
        (Figure5FreshPKE.advantage p base μ g (Figure5CoeffMultiCCA.list p base u c A) +
         (g:ℝ)/(2:ℝ)^(8*p.secBytes) + ((K:ℝ)+E)/(2:ℝ)^(8*p.seedSEBytes))) +
        searchCorrection p g f d (table4 p) (seedMass p)) +
      (if d=0 then 0 else 1/(2:ℝ)^exceptionBits p) := by
  let N := u*c
  let g := qG+(N-1)+d
  obtain ⟨key,enc⟩ := Figure5CoeffMultiCCA.row_budgets p base u c A qG d qK qE hg hd hk he
  have law := Figure5FreshBridge.raw_bound p base g (Figure5CoeffMultiCCA.list p base u c A)
    (qK+(u-1)) (qE+(N-1)+d+d*g) key enc
  exact (Figure5CoeffMultiCCA.raw_multi p base u c A qG qF d hg hf hd ok).trans
    (add_le_add_left (mul_le_mul_of_nonneg_left (add_le_add_left law _) (Nat.cast_nonneg _)) _)

end
end Frodo.Security.Figure5FreshCCA

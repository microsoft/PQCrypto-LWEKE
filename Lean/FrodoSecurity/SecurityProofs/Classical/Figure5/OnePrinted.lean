import SecurityProofs.Classical.Figure5.OnePadded
import SecurityProofs.Classical.Figure5.GaussianDivergence

/-! One user and one challenge, using the actual raw ideal generator,
tagged expansion, and the profile's printed Table 3 divergence ceiling.
The two uniform-secret LWE distinguishers both use the padded true branch. -/
namespace Frodo.Security.Figure5OnePrinted

open Frodo Ietf USimulation Figure5Profile
open Figure5CoeffRecovery (ListProg)
open Figure5CoeffHybrid (Att)
open Figure5FreshMatrixOracle (Table)
open Figure5CoeffSim (rowCost gCost fCost dCost)
open Figure5FreshGenSource (law family rawGame)
open Figure5GaussianDivergence (ceiling)
open Figure5OnePadded (uniformBound)
open Figure5Expansion (table4 seedMass exceptionBits)
open Frodo.KEM (Profile)
noncomputable section

/-- The CCA bound at a supplied estimate for the two LWE tests. Simulated
decapsulations may evaluate at most d*g additional encryption rows. -/
def bound (p : Profile) (g f d k e : ℕ) (ε : ℝ) : ℝ :=
  let E := e+d*g
  let N := (1+k)*(16*p.n) + (1+E)*(16*p.n+64)
  let success := min 1 (ε + (g:ℝ)/(2:ℝ)^(8*p.secBytes) +
    ((k:ℝ)+E)/(2:ℝ)^(8*p.seedSEBytes))
  (success*Real.exp ((N:ℝ)*(ceiling p:ℝ)))^(1-1/NoiseOWGaussian.order p) +
    searchCorrection p g f d (table4 p) (seedMass p) + (if d=0 then 0 else 1/(2:ℝ)^exceptionBits p)

private theorem uniform_nonneg (p : Profile) (base : Primitives) (μ : PMF ℤ) (g : ℕ)
    (B : Table p → ListProg p) (t : ℕ) : 0 ≤ uniformBound p base μ g B t := by
  unfold uniformBound LWEBridge.uniformSecretAdv
  exact div_nonneg (by positivity) (Figure5GatedGenCCA.acceptance_pos p).le

private theorem bound_le (p : Profile) (g f d k e : ℕ) (ε : ℝ) (hn : 0 ≤ ε) :
    Figure5FreshLWE.bound p 1 g f d k (e+d*g) ε ≤ bound p g f d k e ε := by
  simp only [Figure5FreshLWE.bound,bound,Nat.cast_one,one_mul]
  apply add_le_add_left
  apply add_le_add_left
  exact Figure5GaussianDivergence.transfer_le_printed p _ _ _ (le_min zero_le_one (by positivity))

/-- Recovery in the actual true-message branch, with the same public seed
and table as the raw ideal generator, before the change of noise law. -/
theorem true_recovery (p : Profile) (base : Primitives) (μ : PMF ℤ) (g : ℕ)
    (B : Table p → ListProg p) (t : ℕ) :
    (((law p).bind fun G => Figure5FreshPKE.freshBranch p (family p base G) μ g (B G) true)
      (some true)).toReal ≤ uniformBound p base μ g B t + (g:ℝ)/(2:ℝ)^(8*p.secBytes) :=
  (Figure5OnePadded.true_estimate p base μ g B).trans
    (add_le_add_left (Figure5OnePadded.normal_le_uniform p base μ g B t) _)

/-- The IETF generator uses independent ideal SHAKE row replies or independently
keyed ideal AES permutations. The decision terms are eight uniform-secret
column advantages and eight row advantages, with a total rank penalty 16/2^t
and the generator's admission multiplier. -/
theorem one (p : Profile) (base : Primitives) (A : Table p → Att p 1) (g f d k e t : ℕ)
    (hg : ∀ G pub, Within gCost (A G pub) g) (hf : ∀ G pub, Within fCost (A G pub) f)
    (hd : ∀ G pub, Within dCost (A G pub) d) (hk : ∀ G pub, Within (rowCost 1 0) (A G pub) k)
    (he : ∀ G pub, Within (rowCost 0 1) (A G pub) e) (ok : rawGame p base 1 1 A none = 0) :
    let μ := NoiseOWGaussian.law (NoiseOWGaussian.scale p)
    let B := fun G => Figure5CoeffOneCCA.list p (family p base G) (A G)
    Figure5MixtureSecurity.advantage (rawGame p base 1 1 A) ok ≤
      bound p g f d k e (uniformBound p base μ g B t) :=
  (Figure5OnePadded.uniform p base A g f d k e t hg hf hd hk he ok).trans
    (bound_le p g f d k e _ (uniform_nonneg p base _ g _ t))


end
end Frodo.Security.Figure5OnePrinted

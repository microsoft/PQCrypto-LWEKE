import SecurityProofs.Classical.Figure5.GatedGenCCA
import SecurityProofs.Classical.Figure5.IdealGenUniformSecret

/-! The accepted uniform-matrix test for the ideal generator can be reduced
to two uniform-secret LWE decision experiments. The gate's acceptance
probability scales both decision terms and the rank-exception cost. -/
namespace Frodo.Security.Figure5GatedUniformSecret
open Frodo Ietf OracleComp Figure5Profile USimulation
open Figure5CoeffRecovery (ListProg)
open Figure5CoeffHybrid (Att)
open Figure5FreshMatrixOracle (Table)
open Figure5FreshMatrix (residueLaw)
open Figure5FreshGenSource (family law rawGame)
open Figure5CoeffSim (rowCost gCost fCost dCost)
open Figure5IdealGenUniformSecret (ringLaw selector normal_to_uniform)
open Figure5GatedGenCCA (ordinary acceptance acceptance_pos lweBound)
open Frodo.KEM (Profile)
noncomputable section

/-- Both source distinguishers use independent uniform secrets. Each has an
n+t row pivot prefix, followed by n column samples or n+8 row samples. -/
def uniformBound (p : Profile) (base : Primitives) (μ : PMF ℤ) (g : ℕ) (B : Table p → ListProg p) (t : ℕ) : ℝ :=
  let χ := residueLaw p.d μ
  let ψ := ringLaw p χ
  let enc := (AlgebraicIetf.ops p base).encode
  let A := (ordinary p base μ g B).2
  let C := LWEBridge.columnTest p.d p.n (PKE.columnDistinguisher χ A enc)
  let R := LWEBridge.rowTest p.d p.n (PKE.rowDistinguisher χ A enc)
  (16*LWEBridge.uniformSecretAdv ψ (selector p t) C +
    16*LWEBridge.uniformSecretAdv ψ (selector p t) R + 32/(2:ℝ)^t) / acceptance p

theorem estimation (p : Profile) (base : Primitives) (μ : PMF ℤ) (g : ℕ) (B : Table p → ListProg p) (t : ℕ) :
    lweBound p base μ g B ≤ uniformBound p base μ g B t := by
  exact div_le_div_of_nonneg_right (normal_to_uniform p t _ _ _) (acceptance_pos p).le

/-- All twelve profiles with positive numbers of users and challenge slots.
The single ideal-generator gate contributes a multiplicative acceptance loss
in the base term of the CCA reduction. -/
theorem indCCA_to_uniform_secret (p : Profile) (base : Primitives) (u c : ℕ) [NeZero u] [NeZero c]
    (A : Table p → Att p u) (qG qF d qK qE t : ℕ)
    (hg : ∀ G pub, Within gCost (A G pub) qG) (hf : ∀ G pub, Within fCost (A G pub) qF)
    (hd : ∀ G pub, Within dCost (A G pub) d)
    (hk : ∀ G pub, Within (rowCost 1 0) (A G pub) qK)
    (he : ∀ G pub, Within (rowCost 0 1) (A G pub) qE)
    (ok : rawGame p base u c A none = 0) :
    let N := u*c
    let g := qG+(N-1)+d
    let μ := NoiseOWGaussian.law (NoiseOWGaussian.scale p)
    let B := fun G => Figure5CoeffMultiCCA.list p (family p base G) u c (A G)
    Figure5MixtureSecurity.advantage (rawGame p base u c A) ok ≤
      Figure5FreshLWE.bound p N g (qF+(N-1)+2*d) d (qK+(u-1)) (qE+(N-1)+d+d*g)
        (uniformBound p base μ g B t) := by
  let g := qG+(u*c-1)+d
  let B := fun G => Figure5CoeffMultiCCA.list p (family p base G) u c (A G)
  have source := Figure5GatedGenCCA.indCCA_to_lwe p base u c A qG qF d qK qE hg hf hd hk he ok
  have head := Figure5GatedGenCCA.mixed_to_lwe p base g B
  exact source.trans (Figure5FreshLWE.bound_mono p _ _ _ _ _ _ ((abs_nonneg _).trans head)
    (estimation p base _ g B t))

end
end Frodo.Security.Figure5GatedUniformSecret

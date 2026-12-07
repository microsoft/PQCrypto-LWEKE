import SecurityProofs.Classical.Figure5.FreshProbe
import SecurityProofs.Classical.Figure5.FreshJensen
import SecurityProofs.Classical.Figure5.FreshHide
import SecurityProofs.Classical.Figure5.FreshTableBranch
import SecurityProofs.Classical.Figure5.FreshAverage
import SecurityProofs.Figure5.FreshPKEGame
import SecurityProofs.Figure5.ExpansionAtomTable

/-! Remove the two hidden expansion addresses from the ordinary base
experiment. In the end-to-end CCA reduction only successful plaintext
recovery is compared, so the address-guessing loss enters once. -/
namespace Frodo.Security.Figure5FreshBridge
open Frodo Ietf Games OracleComp Figure5Profile AdaptiveNoise USimulation
open Figure5CoeffRecovery (ListProg recover transfer rawSuccess gaussianAdvantage)
open Figure5FreshPKE (atRows freshBranch advantage)
open Figure5FreshIND (branchLaw)
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section

/-- A single challenge branch, for any coefficient law and both bit values.
The independent table remains available to the tester after either change
of game. Its public view can depend on both freshly sampled noise rows. -/
theorem branch_gap (p : Profile) (base : Primitives) (μ : PMF ℤ) (g : ℕ) (B : ListProg p) (b : Bool)
    (k e : ℕ) (hk : ∀ pk c, Within (NoiseTape.weight 1 0) (B pk c) k)
    (he : ∀ pk c, Within (NoiseTape.weight 0 1) (B pk c) e) :
    |((branchLaw p base g B μ b) (some true)).toReal -
       ((freshBranch p base μ g B b) (some true)).toReal| ≤
      ((k:ℝ)+e)/(2:ℝ)^(8*p.seedSEBytes) := by
  rw [Figure5FreshTableBranch.law,freshBranch]
  apply Figure5FreshAverage.bind_gap
  intro x
  apply Figure5FreshAverage.bind_gap
  intro y
  apply Figure5FreshAverage.bind_gap
  intro T
  have key := Figure5FreshProbe.test_budget p base g B b x y 1 0 k hk
  have enc := Figure5FreshProbe.test_budget p base g B b x y 0 1 e he
  have h := Figure5FreshHide.pmf_gap p T x y _ k e key enc
  simp only [Figure5FreshProbe.fixed_test] at h
  have card : Fintype.card (Seed p) = 2^(8*p.seedSEBytes) :=
    Figure5ExpansionAtom.byte_card p.seedSEBytes
  simpa only [card,Nat.cast_pow,Nat.cast_ofNat,add_div] using h

/-- Direct comparison of the two normalized IND advantages. Comparing
both branches can cost twice the single-branch loss. -/
theorem ind_gap (p : Profile) (base : Primitives) (g : ℕ) (B : ListProg p) (k e : ℕ)
    (hk : ∀ pk c, Within (NoiseTape.weight 1 0) (B pk c) k)
    (he : ∀ pk c, Within (NoiseTape.weight 0 1) (B pk c) e) :
    let μ := NoiseOWGaussian.law (NoiseOWGaussian.scale p)
    |gaussianAdvantage p base g B - advantage p base μ g B| ≤
      2*(((k:ℝ)+e)/(2:ℝ)^(8*p.seedSEBytes)) := by
  let μ := NoiseOWGaussian.law (NoiseOWGaussian.scale p)
  dsimp only
  rw [Figure5FreshIND.gaussian_eq,Figure5FreshPKE.advantage_eq]
  let s := fun b => ((branchLaw p base g B μ b) (some true)).toReal
  let t := fun b => ((freshBranch p base μ g B b) (some true)).toReal
  let h := ((k:ℝ)+e)/(2:ℝ)^(8*p.seedSEBytes)
  have a : |s true - t true| ≤ h := branch_gap p base μ g B true k e hk he
  have b : |s false - t false| ≤ h := branch_gap p base μ g B false k e hk he
  calc
    _ ≤ |(s true - s false) - (t true - t false)| := abs_abs_sub_abs_le_abs_sub ..
    _ = |(s true - t true) - (s false - t false)| := by ring_nf
    _ ≤ |s true - t true| + |s false - t false| := abs_sub _ _
    _ ≤ 2*h := by linarith

/-- Compare recovery to the acceptance probability of the true branch. This
orientation also permits averaging over an independent public setup. -/
theorem raw_to_branch (p : Profile) (base : Primitives) (g : ℕ) (B : ListProg p) (k e : ℕ)
    (hk : ∀ pk c, Within (NoiseTape.weight 1 0) (B pk c) k)
    (he : ∀ pk c, Within (NoiseTape.weight 0 1) (B pk c) e) :
    let μ := NoiseOWGaussian.law (NoiseOWGaussian.scale p)
    rawSuccess p base g B ≤ transfer p (1+k) (1+e)
      (min 1 (((freshBranch p base μ g B true) (some true)).toReal +
        ((k:ℝ)+e)/(2:ℝ)^(8*p.seedSEBytes))) := by
  let μ := NoiseOWGaussian.law (NoiseOWGaussian.scale p)
  let E := NoiseMixture.mixture (NoiseFull.profileLaw p μ) (fun T => NoiseTape.fixed T (recover p base g B))
  have recoverHit := Figure5FreshIND.shared_recover_le_true p base g B μ
  have switch := (abs_le.mp (branch_gap p base μ g B true k e hk he)).2
  have upper : (E (some true)).toReal ≤ min 1 (((freshBranch p base μ g B true) (some true)).toReal +
        ((k:ℝ)+e)/(2:ℝ)^(8*p.seedSEBytes)) := by
    apply le_min (by simpa using ENNReal.toReal_mono (by simp : (1:ℝ≥0∞) ≠ ⊤) (E.coe_le_one (some true)))
    change (E (some true)).toReal ≤ _ at recoverHit
    linarith only [recoverHit,switch]
  have changed := Figure5Expansion.gaussian_substitution p (recover p base g B) (1+k) (1+e)
    (Figure5CoeffRecovery.recovery_caps p base g B k e hk he)
  apply changed.trans
  exact Figure5FreshJensen.transfer_mono p _ _ ENNReal.toReal_nonneg upper


/-- Transfer the Table 3 recovery event to ordinary fresh-noise IND-CPA.
Only the real-message branch sees an address replacement in this bound. -/
theorem raw_bound (p : Profile) (base : Primitives) (g : ℕ) (B : ListProg p) (k e : ℕ)
    (hk : ∀ pk c, Within (NoiseTape.weight 1 0) (B pk c) k)
    (he : ∀ pk c, Within (NoiseTape.weight 0 1) (B pk c) e) :
    let μ := NoiseOWGaussian.law (NoiseOWGaussian.scale p)
    rawSuccess p base g B ≤ transfer p (1+k) (1+e)
      (min 1 (advantage p base μ g B + (g:ℝ)/(2:ℝ)^(8*p.secBytes) +
        ((k:ℝ)+e)/(2:ℝ)^(8*p.seedSEBytes))) := by
  let μ := NoiseOWGaussian.law (NoiseOWGaussian.scale p)
  have freshDummy := Figure5FreshPKE.fresh_dummy p base μ g B
  have oriented := le_abs_self (((freshBranch p base μ g B true) (some true)).toReal -
      ((freshBranch p base μ g B false) (some true)).toReal)
  rw [← Figure5FreshPKE.advantage_eq] at oriented
  apply (raw_to_branch p base g B k e hk he).trans
  apply Figure5FreshJensen.transfer_mono p _ _
    (le_min zero_le_one (add_nonneg ENNReal.toReal_nonneg (by positivity)))
  apply min_le_min_left
  linarith only [freshDummy,oriented]

end
end Frodo.Security.Figure5FreshBridge

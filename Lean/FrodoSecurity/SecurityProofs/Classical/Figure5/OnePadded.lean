import SecurityProofs.Classical.Figure5.OnePadOracle
import SecurityProofs.Classical.Figure5.PaddedGate
import SecurityProofs.Classical.Figure5.OneTrue
import SecurityProofs.Classical.Figure5.GatedUniformSecret

/-! One-user, one-challenge Figure 5 CCA in the ideal tagged-noise and
decoded-generator model. Constant-size list postprocessing admits a single
eight-column/eight-row comparison on both generator families. -/
namespace Frodo.Security.Figure5OnePadded
open Frodo Ietf Algebraic Figure5Profile USimulation
open Figure5FreshMatrixOracle (Table withOracle auxiliaryLaw)
open Figure5CoeffRecovery (ListProg)
open Figure5CoeffSim (rowCost gCost fCost dCost)
open Figure5CoeffHybrid (Att)
open Figure5FreshGenSource (family law rawGame)
open Figure5FreshGenIND (seeds participant)
open Figure5FreshMatrix (residueLaw retainSeed matrixGame)
open Figure5GatedGenCCA (ordinary acceptance acceptance_pos)
open Figure5IdealGenUniformSecret (ringLaw selector normal_to_uniform)
open Figure5OnePadOracle (padded)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
open private Figure5AESGatedIND.programmed from SecurityProofs.Classical.Figure5.AESGatedIND
open private Figure5FreshPKE.bind_bounded from SecurityProofs.Figure5.FreshPKEGame

def test (p : Profile) (base : Primitives) (μ : PMF ℤ) (g : ℕ) (B : Table p → ListProg p) :=
  Theorem3Direct.guess (ordinary p base μ g (fun G => padded p g (B G))).2 (AlgebraicIetf.ops p base).encode true

def normalBound (p : Profile) (base : Primitives) (μ : PMF ℤ) (g : ℕ) (B : Table p → ListProg p) : ℝ :=
  let χ := residueLaw p.d μ
  let F := test p base μ g B
  (8*PKE.colAdv χ (Theorem3Direct.colTest χ F) + 8*PKE.rowAdv χ (Theorem3Direct.rowTest χ F)) / acceptance p

theorem mixed (p : Profile) (base : Primitives) (μ : PMF ℤ) (g : ℕ) (B : Table p → ListProg p) :
    Figure5FreshGenIND.mixed p (law p) (family p base) μ g (fun G => padded p g (B G)) ≤ normalBound p base μ g B := by
  let V := fun G => padded p g (B G)
  let D := seeds p base
  let C := participant p μ g V
  let χ := residueLaw p.d μ
  let enc := (AlgebraicIetf.ops p base).encode
  let zero := Vector.replicate p.secBytes (0:UInt8)
  have eq := Figure5FreshGenIND.mixed_game p (law p) base (family p base) μ g V
    (Figure5FreshGenSource.gen_eq p base) (Figure5FreshGenSource.matrixSeed_eq p base)
    (Figure5FreshGenSource.encode_eq p base)
  change Figure5FreshGenIND.mixed p (law p) (family p base) μ g V =
    2*|Hybrid.win ((law p).bind fun G => D.bind fun s => matrixGame χ (C s G) enc (G s))-1/2| at eq
  rw [eq,PMF.bind_comm (law p) D]
  cases h : p.generator with
  | shake =>
    have ha : p.generator ≠ .aes := by rw [h]; decide
    have tab : law p = SHAKEMatrix.flat (Table p) := by simp [law,h]
    let π := Figure5FreshMatrixOracle.auxiliary p D
    let A := Figure5FreshGenIND.ordinary p base μ g V
    have chosen : ordinary p base μ g V = ⟨_,A⟩ := dif_neg ha
    rw [tab]
    erw [Figure5FreshMatrixOracle.uniform_indCPA_shared]
    change 2*|Hybrid.win (PKE.indCpaGame χ A enc)-1/2| ≤ _
    unfold normalBound test
    change _ ≤ (8*PKE.colAdv χ (Theorem3Direct.colTest χ (Theorem3Direct.guess (ordinary p base μ g V).2 enc true)) +
      8*PKE.rowAdv χ (Theorem3Direct.rowTest χ (Theorem3Direct.guess (ordinary p base μ g V).2 enc true)))/acceptance p
    rw [chosen,acceptance,if_neg ha,div_one]
    erw [Theorem3Direct.normalized_eq]
    have e (b : Bool) := Figure5OnePadOracle.branch_eq p base μ g B π b
    change ∀ b, Theorem3Direct.guess A enc b = _ at e
    erw [e true,e false,←Theorem3Direct.normalized_eq]
    exact Theorem3PaddedList.normalized _ _ _ _ _
  | aes =>
    have tab : law p = Figure5FreshAESOracle.tableLaw p := by simp [law,h]
    let π := auxiliaryLaw p D (Figure5FreshAESOracle.tableLaw p)
    let U := Figure5AESGatedIND.ordinary p h D C zero
    have chosen : ordinary p base μ g V = ⟨_,U⟩ := dif_pos h
    rw [tab]
    unfold normalBound test
    change _ ≤ (8*PKE.colAdv χ (Theorem3Direct.colTest χ (Theorem3Direct.guess (ordinary p base μ g V).2 enc true)) +
      8*PKE.rowAdv χ (Theorem3Direct.rowTest χ (Theorem3Direct.guess (ordinary p base μ g V).2 enc true)))/acceptance p
    rw [chosen,acceptance,if_pos h]
    apply (le_div_iff₀ (Figure5AESCondition.rho_pos p)).mpr
    rw [Figure5AESGatedIND.exact_adv p h χ D C enc zero]
    exact Figure5PaddedGate.normalized χ zero g (Figure5OnePadOracle.lists p μ π B)
      (Figure5AESGatedIND.admission p h) (Figure5AESGatedIND.programmed p D C) enc
      (Figure5OnePadOracle.branch_eq p base μ g B π)

theorem true_estimate (p : Profile) (base : Primitives) (μ : PMF ℤ) (g : ℕ) (B : Table p → ListProg p) :
    (((law p).bind fun G => Figure5FreshPKE.freshBranch p (family p base G) μ g (B G) true) (some true)).toReal ≤
      normalBound p base μ g B + (g:ℝ)/(2:ℝ)^(8*p.secBytes) := by
  let F := fun b G => Figure5FreshPKE.freshBranch p (family p base G) μ g (padded p g (B G)) b
  have dom := Figure5FreshAverage.bind_le_add (law p)
    (fun G => Figure5FreshPKE.freshBranch p (family p base G) μ g (B G) true) (F true) (some true) 0
    (fun G => by simpa only [add_zero] using Figure5OnePadOracle.true_le p (family p base G) μ g (B G))
  rw [add_zero] at dom
  have lo : (((law p).bind (F false)) (some true)).toReal ≤ (g:ℝ)/(2:ℝ)^(8*p.secBytes) :=
    Figure5FreshPKE.bind_bounded _ _ _ _ (by positivity)
      (fun G => Figure5FreshPKE.fresh_dummy p (family p base G) μ g (padded p g (B G)))
  have gap := mixed p base μ g B
  change |(((law p).bind (F true)) (some true)).toReal - (((law p).bind (F false)) (some true)).toReal| ≤ _ at gap
  exact dom.trans (by linarith [(abs_le.mp gap).2])

/-- The original Figure 5 game uses its original query bounds. Padding is
private deterministic work after the list computation. -/
theorem one (p : Profile) (base : Primitives) (A : Table p → Att p 1) (g f d k e : ℕ)
    (hg : ∀ G pub, Within gCost (A G pub) g) (hf : ∀ G pub, Within fCost (A G pub) f)
    (hd : ∀ G pub, Within dCost (A G pub) d) (hk : ∀ G pub, Within (rowCost 1 0) (A G pub) k)
    (he : ∀ G pub, Within (rowCost 0 1) (A G pub) e) (ok : rawGame p base 1 1 A none = 0) :
    let μ := NoiseOWGaussian.law (NoiseOWGaussian.scale p)
    let B := fun G => Figure5CoeffOneCCA.list p (family p base G) (A G)
    Figure5MixtureSecurity.advantage (rawGame p base 1 1 A) ok ≤
      Figure5FreshLWE.bound p 1 g f d k (e+d*g) (normalBound p base μ g B) := by
  let src := Figure5FreshGenSource.raw_eq p base 1 1 A
  have legal : Figure5FreshSetup.game (law p) p (family p base) 1 1 A none = 0 := src ▸ ok
  change 2*|((rawGame p base 1 1 A) (some true)).toReal - 1/2| ≤ _
  rw [src]
  exact Figure5OneTrue.one (law p) p (family p base) A g f d k e hg hf hd hk he legal _ (true_estimate p base _ g _)

def uniformBound (p : Profile) (base : Primitives) (μ : PMF ℤ) (g : ℕ) (B : Table p → ListProg p) (t : ℕ) : ℝ :=
  let χ := residueLaw p.d μ
  let ψ := ringLaw p χ
  let F := test p base μ g B
  let C := LWEBridge.columnTest p.d p.n (Theorem3Direct.colTest χ F)
  let R := LWEBridge.rowTest p.d p.n (Theorem3Direct.rowTest χ F)
  (8*LWEBridge.uniformSecretAdv ψ (selector p t) C +
    8*LWEBridge.uniformSecretAdv ψ (selector p t) R + 16/(2:ℝ)^t) / acceptance p

theorem normal_le_uniform (p : Profile) (base : Primitives) (μ : PMF ℤ) (g : ℕ) (B : Table p → ListProg p) (t : ℕ) :
    normalBound p base μ g B ≤ uniformBound p base μ g B t := by
  let χ := residueLaw p.d μ
  let F := test p base μ g B
  apply div_le_div_of_nonneg_right _ (acceptance_pos p).le
  have h := normal_to_uniform p t χ (Theorem3Direct.colTest χ F) (Theorem3Direct.rowTest χ F)
  dsimp only at h ⊢
  rw [div_eq_mul_inv] at h ⊢
  linarith

theorem uniform (p : Profile) (base : Primitives) (A : Table p → Att p 1) (g f d k e t : ℕ)
    (hg : ∀ G pub, Within gCost (A G pub) g) (hf : ∀ G pub, Within fCost (A G pub) f)
    (hd : ∀ G pub, Within dCost (A G pub) d) (hk : ∀ G pub, Within (rowCost 1 0) (A G pub) k)
    (he : ∀ G pub, Within (rowCost 0 1) (A G pub) e) (ok : rawGame p base 1 1 A none = 0) :
    let μ := NoiseOWGaussian.law (NoiseOWGaussian.scale p)
    let B := fun G => Figure5CoeffOneCCA.list p (family p base G) (A G)
    Figure5MixtureSecurity.advantage (rawGame p base 1 1 A) ok ≤
      Figure5FreshLWE.bound p 1 g f d k (e+d*g) (uniformBound p base μ g B t) := by
  let μ := NoiseOWGaussian.law (NoiseOWGaussian.scale p)
  let B := fun G => Figure5CoeffOneCCA.list p (family p base G) (A G)
  apply (one p base A g f d k e hg hf hd hk he ok).trans
  apply Figure5FreshLWE.bound_mono
  · exact div_nonneg (add_nonneg (mul_nonneg (by norm_num) (abs_nonneg _)) (mul_nonneg (by norm_num) (abs_nonneg _))) (acceptance_pos p).le
  · exact normal_le_uniform p base μ g B t

end
end Frodo.Security.Figure5OnePadded

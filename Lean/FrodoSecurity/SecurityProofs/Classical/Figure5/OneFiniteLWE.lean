import SecurityProofs.Classical.Figure5.OneFinite

/-! Exact rounded-Gaussian errors in the standard decision-LWE challenger,
with 330-bit Frodo noise draws inside both reduced adversaries. -/
namespace Frodo.Security.Figure5OneFiniteLWE
open Frodo Ietf USimulation Figure5Profile NormalGame
open Figure5CoeffRecovery (ListProg)
open Figure5CoeffHybrid (Att)
open Figure5CoeffSim (rowCost gCost fCost dCost)
open Figure5FreshMatrixOracle (Table)
open Figure5FreshGenSource (family rawGame)
open Figure5FiniteGaussian320 (coefficientBudget)
open Figure5FreshMatrix (residueLaw)
open Figure5IdealGenUniformSecret (ringLaw selector)
open Figure5GatedGenCCA (acceptance acceptance_pos)
open Figure5OneFinite (gaussian finite)
open Frodo.KEM (Profile)
open private Figure5OneFinite.product_gap Figure5OneFinite.bind_step from SecurityProofs.Classical.Figure5.OneFinite
open private Figure5OnePrinted.uniform_nonneg from SecurityProofs.Classical.Figure5.OnePrinted
noncomputable section
private abbrev δ : ℝ := 1/2^320
private abbrev ψ (p : Profile) (μ : PMF ℤ) := ringLaw p (residueLaw p.d μ)

private theorem noise_gap (p : Profile) (k : ℕ) (K : Col (LWEBridge.Z p.d) k → PMF Bool) :
    |Hybrid.win ((noise (ψ p (finite p)) k).bind K) -
      Hybrid.win ((noise (ψ p (gaussian p)) k).bind K)| ≤ k*δ := by
  rw [abs_sub_comm]
  simp only [Hybrid.win,noise,ψ,ringLaw,residueLaw,PMF.map_comp,← Hybrid.inds_map,PMF.bind_map]
  exact Figure5OneFinite.product_gap p _ _ true

/-- The prefix and remaining rows have a common uniform secret. Only their
error vectors change. The ideal experiment and the test are identical. -/
theorem uniform_adv_le (p : Profile) {n m t : ℕ} (choose : Selector (LWEBridge.Z p.d) n t)
    (B : Mtx (LWEBridge.Z p.d) m n × Col (LWEBridge.Z p.d) m → PMF Bool) :
    LWEBridge.uniformSecretAdv (ψ p (finite p)) choose B ≤
      LWEBridge.uniformSecretAdv (ψ p (gaussian p)) choose B + ((t:ℝ)+m)/2^320 := by
  let F := reduce choose B
  have h : |Hybrid.win (sourceReal (ψ p (finite p)) F) -
      Hybrid.win (sourceReal (ψ p (gaussian p)) F)| ≤ ((t:ℝ)+m)/2^320 := by
    rw [show ((t:ℝ)+m)/2^320 = t*δ+m*δ by unfold δ; ring]
    simp only [sourceReal_eq]
    unfold Hybrid.win
    apply Figure5FreshAverage.bind_gap
    intro Y
    apply Figure5FreshAverage.bind_gap
    intro s
    apply Figure5OneFinite.bind_step _ _ _ _ _ _ _ (noise_gap p t _)
    intro e₀
    apply Figure5FreshAverage.bind_gap
    intro X
    exact noise_gap p m _
  unfold LWEBridge.uniformSecretAdv
  exact (abs_sub_le _ (Hybrid.win (sourceReal (ψ p (gaussian p)) F)) _).trans
    ((add_le_add_left h _).trans_eq (add_comm _ _))

/-- The public challenge uses the ideal noise. The two column and row tests
retain the finite sampler for their own Frodo noise and list simulation. -/
def bound (p : Profile) (base : Primitives) (g : ℕ) (B : Table p → ListProg p) (t : ℕ) : ℝ :=
  let χ := residueLaw p.d (finite p)
  let F := Figure5OnePadded.test p base (finite p) g B
  let C := LWEBridge.columnTest p.d p.n (Theorem3Direct.colTest χ F)
  let R := LWEBridge.rowTest p.d p.n (Theorem3Direct.rowTest χ F)
  (8*LWEBridge.uniformSecretAdv (ψ p (gaussian p)) (selector p t) C +
    8*LWEBridge.uniformSecretAdv (ψ p (gaussian p)) (selector p t) R + 16/(2:ℝ)^t +
    8*((2*p.n+t:ℕ)+(2*p.n+8+t:ℕ):ℝ)/(2:ℝ)^320) / acceptance p

theorem challenger (p : Profile) (base : Primitives) (g : ℕ) (B : Table p → ListProg p) (t : ℕ) :
    Figure5OnePadded.uniformBound p base (finite p) g B t ≤ bound p base g B t := by
  let χ := residueLaw p.d (finite p)
  let F := Figure5OnePadded.test p base (finite p) g B
  let C := LWEBridge.columnTest p.d p.n (Theorem3Direct.colTest χ F)
  let R := LWEBridge.rowTest p.d p.n (Theorem3Direct.rowTest χ F)
  have col := uniform_adv_le p (selector p t) C
  have row := uniform_adv_le p (selector p t) R
  apply div_le_div_of_nonneg_right _ (acceptance_pos p).le
  change 8*LWEBridge.uniformSecretAdv (ψ p (finite p)) (selector p t) C +
    8*LWEBridge.uniformSecretAdv (ψ p (finite p)) (selector p t) R + _ ≤
    8*LWEBridge.uniformSecretAdv (ψ p (gaussian p)) (selector p t) C +
    8*LWEBridge.uniformSecretAdv (ψ p (gaussian p)) (selector p t) R + _ + _
  push_cast at col row ⊢
  apply (add_le_add (add_le_add (mul_le_mul_of_nonneg_left col (by norm_num : (0:ℝ) ≤ 8))
    (mul_le_mul_of_nonneg_left row (by norm_num : (0:ℝ) ≤ 8))) (le_refl _)).trans_eq
  ring

private theorem printed_mono (p : Profile) (g f d k e : ℕ) (a b : ℝ) (ha : 0 ≤ a) (h : a ≤ b) :
    Figure5OnePrinted.bound p g f d k e a ≤ Figure5OnePrinted.bound p g f d k e b := by
  unfold Figure5OnePrinted.bound
  apply add_le_add_left
  apply add_le_add_left
  apply Real.rpow_le_rpow
  · exact mul_nonneg (le_min zero_le_one (by positivity)) (Real.exp_pos _).le
  · exact mul_le_mul_of_nonneg_right (min_le_min_left _ (add_le_add_left (add_le_add_left h _) _)) (Real.exp_pos _).le
  · have hord := NoiseOWGaussian.order_gt_one p
    exact sub_nonneg.mpr ((div_le_one (by linarith)).mpr hord.le)

/-- Original single-user, single-challenge CCA, the printed Table 3 ceiling,
finite private noise, and the standard exact-Gaussian decision-LWE games. -/
theorem one (p : Profile) (base : Primitives) (A : Table p → Att p 1) (g f d k e t : ℕ)
    (hg : ∀ G pub, Within gCost (A G pub) g) (hf : ∀ G pub, Within fCost (A G pub) f)
    (hd : ∀ G pub, Within dCost (A G pub) d) (hk : ∀ G pub, Within (rowCost 1 0) (A G pub) k)
    (he : ∀ G pub, Within (rowCost 0 1) (A G pub) e) (ok : rawGame p base 1 1 A none = 0) :
    let B := fun G => Figure5CoeffOneCCA.list p (family p base G) (A G)
    Figure5MixtureSecurity.advantage (rawGame p base 1 1 A) ok ≤
      Figure5OnePrinted.bound p g f d k e (bound p base g B t +
        (coefficientBudget p (1+k) (1+(e+d*g)):ℝ)/2^320) := by
  apply (Figure5OneFinite.one p base A g f d k e t hg hf hd hk he ok).trans
  apply printed_mono
  · exact add_nonneg (Figure5OnePrinted.uniform_nonneg p base _ g _ t) (by positivity)
  · exact add_le_add_left (challenger p base g _ t) _

end
end Frodo.Security.Figure5OneFiniteLWE

import SecurityProofs.Figure5.MultiToIND
import SecurityProofs.Shared.NoiseMixture

/-! A Figure 4 run samples one expansion table shared by all keys, challenges,
decapsulations and tests. Concavity permits a bound on the *mean* seeded
decryption error when the table is random. -/
namespace Frodo.Security.Figure5MixtureSecurity
open Frodo Games OracleComp OracleSpec USimulation Figure5Profile Figure5CipherAtom
open Figure5DecapGuess (gCost fCost)
open Figure5CrossReject (decapsCost)
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
attribute [local instance] Figure5Profile.bytesSampler
set_option linter.unusedSectionVars false
set_option maxHeartbeats 750000

variable {T : Type} [Fintype T]

def mean (μ : PMF T) (f : T → ℝ) : ℝ := ∑ t, (μ t).toReal * f t

theorem mean_fintype_sum {I J : Type} [Fintype I] [Fintype J] (μ : PMF I) (h : I → J → ℝ) :
    mean μ (fun i => ∑ j,h i j) = ∑ j,mean μ (fun i => h i j) := by
  simp only [mean,Finset.mul_sum]; exact Finset.sum_comm

theorem mean_eq_avg (μ : PMF T) (f : T → ℝ) : mean μ f = NoiseMixture.avg μ f := by
  simp [mean,NoiseMixture.avg,tsum_fintype]

theorem const_mean (μ : PMF T) (a : ℝ) : mean μ (fun _ => a) = a := by
  unfold mean
  rw [← Finset.sum_mul]
  have h : ∑ t, (μ t).toReal = 1 := by
    simpa only [AdaptiveNoise.mass,tsum_fintype] using (AdaptiveNoise.mass_sum μ).tsum_eq
  rw [h,one_mul]

theorem mean_add (μ : PMF T) (f g : T → ℝ) :
    mean μ (fun t => f t + g t) = mean μ f + mean μ g := by
  simp only [mean,mul_add,Finset.sum_add_distrib]

theorem mean_scale (μ : PMF T) (a : ℝ) (f : T → ℝ) :
    mean μ (fun t => a * f t) = a * mean μ f := by
  unfold mean
  rw [Finset.mul_sum]
  exact Finset.sum_congr rfl fun _ _ => mul_left_comm ..

theorem mean_sum (μ : PMF T) {J : Type} [Fintype J] (f : T → J → ℝ) :
    mean μ (fun t => ∑ j, f t j) = ∑ j, mean μ (fun t => f t j) := by
  simp only [mean,Finset.mul_sum]
  rw [Finset.sum_comm]

theorem mean_mono (μ : PMF T) {f g : T → ℝ} (h : ∀ t, μ t ≠ 0 → f t ≤ g t) :
    mean μ f ≤ mean μ g := by
  apply Finset.sum_le_sum; intro t _
  by_cases e : μ t = 0
  · simp [e]
  · exact mul_le_mul_of_nonneg_left (h t e) ENNReal.toReal_nonneg

theorem mean_sqrt (μ : PMF T) (f : T → ℝ) (hn : ∀ t, 0 ≤ f t) :
    mean μ (fun t => Real.sqrt (f t)) ≤ Real.sqrt (mean μ f) := by
  let a := mean μ (fun t => Real.sqrt (f t))
  have h : 0 ≤ mean μ (fun t => (Real.sqrt (f t) - a)^2) :=
    Finset.sum_nonneg fun _ _ => mul_nonneg ENNReal.toReal_nonneg (sq_nonneg _)
  have eq : mean μ (fun t => (Real.sqrt (f t) - a)^2) = mean μ f - 2*a*a + a^2 := by
    have poly (t : T) : (Real.sqrt (f t) - a)^2 = f t + ((-2*a)*Real.sqrt (f t) + a^2) := by
      nlinarith only [Real.sq_sqrt (hn t)]
    simp only [poly,mean_add,mean_scale,const_mean]
    dsimp only [a]
    ring
  rw [eq] at h
  apply Real.le_sqrt_of_sq_le
  change a^2 ≤ mean μ f
  linarith

def game (μ : PMF T) (p : Profile) (pr : T → Ietf.Primitives) (u c : ℕ) (A : T → Attacker p u) :
    PMF (Option Bool) :=
  NoiseMixture.mixture μ fun t => runROM (indCCA (saltedFO (pke p (pr t)) (wire p)) u c (A t))

def advantage (law : PMF (Option Bool)) (_legal : law none = 0) : ℝ :=
  2 * |(law (some true)).toReal - 1/2|

theorem mean_win (μ : PMF T) (g : T → ProbComp Bool) :
    ((NoiseMixture.mixture μ g) (some true)).toReal = mean μ (fun t => NoiseMixture.atom (g t)) := by
  rw [mean_eq_avg, NoiseMixture.mixed_win]

theorem supported_legal (μ : PMF T) (g : T → ProbComp Bool)
    (h : (NoiseMixture.mixture μ g) none = 0) (t : T) (ht : μ t ≠ 0) : probFailure (g t) = 0 := by
  rw [NoiseMixture.mixture,PMF.bind_apply] at h
  exact (mul_eq_zero.mp (ENNReal.tsum_eq_zero.mp h t)).resolve_left ht

theorem normalized_le (μ : PMF T) (g : T → ProbComp Bool)
    (h : (NoiseMixture.mixture μ g) none = 0) (rhs : T → ℝ)
    (hb : ∀ t (ht : μ t ≠ 0), indAdvantage (g t) (supported_legal μ g h t ht) ≤ rhs t) :
    advantage (NoiseMixture.mixture μ g) h ≤ mean μ rhs := by
  let x := fun t => NoiseMixture.atom (g t) - 1/2
  have ex : mean μ x = NoiseMixture.avg μ (fun t => NoiseMixture.atom (g t)) - 1/2 := by
    simp only [x,sub_eq_add_neg,mean_add,const_mean]
    rw [mean_eq_avg]
  have tri : |mean μ x| ≤ mean μ (fun t => |x t|) := by
    unfold mean
    simpa only [abs_mul,abs_of_nonneg ENNReal.toReal_nonneg] using
      Finset.abs_sum_le_sum_abs (fun t => (μ t).toReal*x t) Finset.univ
  rw [advantage,NoiseMixture.mixed_win,← ex]
  apply (mul_le_mul_of_nonneg_left tri (by norm_num : (0:ℝ) ≤ 2)).trans
  rw [← mean_scale]
  apply mean_mono μ
  intro t ht
  exact (Games.indAdvantage_eq (g t) (supported_legal μ g h t ht)).symm.le.trans (hb t ht)

/-- The two ciphertext tests need only upper-bound the mean maximum atom.
Their advantages are averaged over the same table as the seeded error. -/
def atom (μ : PMF T) (p : Profile) (pr : T → Ietf.Primitives) (δ : ℝ) : ℝ :=
  min (Real.sqrt (mean μ (fun t => collisionTestAdv p (pr t)) + 2*δ))
    (Real.sqrt (mean μ (fun t => offsetAdv p (pr t) (zeroMessage p)) + 1/(2:ℝ)^(8*p.secBytes)))

theorem mean_atom (μ : PMF T) (p : Profile) (pr : T → Ietf.Primitives) (δ : ℝ)
    (hδ : mean μ (fun t => seededFailure p (pr t)) ≤ δ) :
    mean μ (fun t => atomBound p (pr t)) ≤ atom μ p pr δ := by
  have cmp (t : T) : 0 ≤ collisionTestAdv p (pr t) := by
    unfold collisionTestAdv Figure5CipherAtom.testAdv Games.indAdvantage ProbComp.advantage'
    exact abs_nonneg _
  have off (t : T) : 0 ≤ offsetAdv p (pr t) (zeroMessage p) := by
    unfold offsetAdv Games.indAdvantage ProbComp.advantage'
    exact abs_nonneg _
  have fail (t : T) : 0 ≤ seededFailure p (pr t) := ENNReal.toReal_nonneg
  apply le_min
  · apply (mean_mono μ (fun t _ => min_le_left _ _)).trans
    apply (mean_sqrt μ _ (fun t => add_nonneg (cmp t) (mul_nonneg (by norm_num : (0:ℝ) ≤ 2) (fail t)))).trans
    rw [mean_add,mean_scale]
    exact Real.sqrt_le_sqrt (by linarith)
  · apply (mean_mono μ (fun t _ => min_le_right _ _)).trans
    apply (mean_sqrt μ _ (fun t => add_nonneg (off t) (show 0 ≤ 1/(2:ℝ)^(8*p.secBytes) by positivity))).trans
    rw [mean_add,const_mean]

def correction (μ : PMF T) (p : Profile) (pr : T → Ietf.Primitives) (g f d : ℕ) (δ : ℝ) : ℝ :=
  ((g:ℝ)+f)/(2:ℝ)^(8*p.secBytes) + (if d = 0 then 0 else (g:ℝ)*δ) +
    (d:ℝ)*atom μ p pr δ + earlierReplayBound p g d

theorem mean_correction (μ : PMF T) (p : Profile) (pr : T → Ietf.Primitives) (g f d : ℕ) (δ : ℝ)
    (hδ : mean μ (fun t => seededFailure p (pr t)) ≤ δ) :
    mean μ (fun t => pairCorrection p (pr t) g f d) ≤ correction μ p pr g f d δ := by
  have ha := mul_le_mul_of_nonneg_left (mean_atom μ p pr δ hδ) (Nat.cast_nonneg d)
  have hd := mul_le_mul_of_nonneg_left hδ (Nat.cast_nonneg g)
  by_cases e : d = 0 <;> simp only [pairCorrection,correction,e,if_true,if_false,mean_add,mean_scale,const_mean] <;>
    linarith

/-- Arbitrary users and challenge slots, with a single shared finite table
drawn before the experiment. Uniform bounds for supported tables suffice.
The absolute advantages on the right are conditional on the table. -/
theorem bound (μ : PMF T) (p : Profile) (pr : T → Ietf.Primitives) (u c : ℕ) (A : T → Attacker p u)
    (qG qF qD : ℕ) (hg : ∀ t, μ t ≠ 0 → ∀ pub, Within gCost (A t pub) qG)
    (hf : ∀ t, μ t ≠ 0 → ∀ pub, Within fCost (A t pub) qF)
    (hd : ∀ t, μ t ≠ 0 → ∀ pub, Within decapsCost (A t pub) qD) (δ : ℝ)
    (hδ : mean μ (fun t => seededFailure p (pr t)) ≤ δ)
    (ok : game μ p pr u c A none = 0) :
    let N := u*c
    let g := qG+(N-1)+qD
    let f := qF+(N-1)+2*qD
    advantage (game μ p pr u c A) ok ≤
      (∑ j : Fin u, ∑ s : Fin c, mean μ (fun t => listTestAdv p (pr t) g (pairList p (pr t) c (A t) j s))) +
        (N:ℝ)*correction μ p pr g f qD δ := by
  let N := u*c
  let g := qG+(N-1)+qD
  let f := qF+(N-1)+2*qD
  let tests := fun t j s => listTestAdv p (pr t) g (pairList p (pr t) c (A t) j s)
  have point := normalized_le μ (fun t => runROM (indCCA (saltedFO (pke p (pr t)) (wire p)) u c (A t))) ok
    (fun t => (∑ j, ∑ s, tests t j s) + (N:ℝ)*pairCorrection p (pr t) g f qD)
    (fun t ht => multi_to_base_explicit p (pr t) u c (A t) qG qF qD (hg t ht) (hf t ht) (hd t ht) _)
  apply point.trans
  rw [mean_add,mean_scale,mean_sum]
  simp_rw [mean_sum]
  apply add_le_add_right
  exact mul_le_mul_of_nonneg_left (mean_correction μ p pr g f qD δ hδ) (Nat.cast_nonneg N)

end
end Frodo.Security.Figure5MixtureSecurity

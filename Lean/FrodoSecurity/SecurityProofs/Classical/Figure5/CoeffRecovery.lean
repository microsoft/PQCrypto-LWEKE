import SecurityProofs.Figure5.CoeffPKE
import SecurityProofs.Figure5.CoeffRecoveryInterface
import SecurityProofs.Classical.Figure5.ExpansionAdaptive
import SecurityProofs.Shared.NoiseTapeSubstitution

/-! Transfer the probability of recovering a message to rounded Gaussian
noise before invoking ordinary IND-CPA for the list-membership test. -/
namespace Frodo.Security.Figure5CoeffRecovery
open Frodo Frodo.Ietf Games OracleComp Figure5Profile AdaptiveNoise USimulation
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
attribute [local instance] bytesSampler

/-- Generate a key and an ordinary encryption of a fresh hidden message,
then ask the list program for guesses. All three participants share rows. -/
def recover (p : Profile) (base : Primitives) (g : ℕ) (B : ListProg p) : OracleComp (profileOracle p) Bool := do
  let k ← Figure5CoeffPKE.keygen p base
  let m ← NoiseTape.draw (Games.uniform (Field p))
  let r ← NoiseTape.draw ($ᵗ (Seed p))
  let c ← Figure5CoeffPKE.encrypt p base k.1 m r
  let guesses ← B k.1 c
  return decide (m ∈ guesses.take g)

theorem fixed_recover (p : Profile) (base : Primitives) (T : NoiseTape.Tables p) (g : ℕ) (B : ListProg p) :
    NoiseTape.fixed T (recover p base g B) = Figure5RevealListIND.recover g (Figure5CoeffPKE.frozen p base T)
      (fun pk c => NoiseTape.fixed T (B pk c)) := by
  simp only [recover,Figure5RevealListIND.recover,NoiseTape.fixed_bind,NoiseTape.fixed_draw,
    Figure5CoeffPKE.fixed_keygen,Figure5CoeffPKE.fixed_encrypt,pure_bind]
  congr 1
  funext k
  congr 1
  funext m
  congr 1
  funext r
  congr 1
  funext xs
  by_cases h : m ∈ xs.take g <;> simp [h,NoiseTape.fixed]

theorem recovery_budget (p : Profile) (base : Primitives) (g : ℕ) (B : ListProg p) (k e b : ℕ)
    (hb : ∀ pk c, Within (NoiseTape.weight k e) (B pk c) b) :
    Within (NoiseTape.weight k e) (recover p base g B) (k+e+b) := by
  unfold recover
  apply (Within.bind (Figure5CoeffPKE.keygen_budget p base k e) (m:=e+b) (fun key => ?_)).mono (by omega)
  apply (Within.bind (NoiseTape.draw_budget _ k e) (m:=e+b) (fun m => ?_)).mono (by omega)
  apply (Within.bind (NoiseTape.draw_budget _ k e) (m:=e+b) (fun r => ?_)).mono (by omega)
  apply Within.bind (Figure5CoeffPKE.encrypt_budget p base key.1 m r k e)
  intro c
  exact (Within.bind (hb key.1 c) (m:=0) (fun _ => by trivial)).mono (by omega)

theorem recovery_caps (p : Profile) (base : Primitives) (g : ℕ) (B : ListProg p) (k e : ℕ)
    (hk : ∀ pk c, Within (NoiseTape.weight 1 0) (B pk c) k)
    (he : ∀ pk c, Within (NoiseTape.weight 0 1) (B pk c) e) :
    FreshCaps (profileSeed p) (slots p.n) (recover p base g B).run ∅ (frodoCaps (1+k) (1+e)) := by
  apply NoiseTape.caps_of_within
  · exact recovery_budget p base g B 1 0 k hk
  · exact recovery_budget p base g B 0 1 e he

/-- Ordinary shared-oracle Gaussian IND advantage. The tester can query the
same Gaussian rows that the challenger used in generating its key and ciphertext. -/
def gaussianAdvantage (p : Profile) (base : Primitives) (g : ℕ) (B : ListProg p) : ℝ :=
  2 * |((game (profileSeed p) (slots p.n) (NoiseOWGaussian.law (NoiseOWGaussian.scale p))
    (NoiseINDGame.experiment (Figure5CoeffPKE.model p base) 1 (tester p g B))) (some true)).toReal - 1/2|

theorem mixed_recover_le (p : Profile) (base : Primitives) (g : ℕ) (B : ListProg p)
    (π : PMF (NoiseTape.Tables p)) :
    ((NoiseMixture.mixture π (fun T => NoiseTape.fixed T (recover p base g B))) (some true)).toReal ≤
      NoiseSignedAverage.mixedAdv π (fun T => Lemma2.experiment (NoiseTape.base (Figure5CoeffPKE.model p base) T) 1
        (fun pub => NoiseINDGame.freeze T (tester p g B pub))) + (g:ℝ)/(2:ℝ)^(8*p.secBytes) := by
  apply average_signed
  intro T
  rw [fixed_recover,Figure5CoeffPKE.base_eq]
  simp_rw [fixed_tester]
  have point := Figure5RevealListIND.to_signed (Figure5CoeffPKE.frozen p base T)
    (Figure5CoeffPKE.total p base T) (Vector.replicate p.secBytes 0) g (fun pk c => NoiseTape.fixed T (B pk c))
  simpa only [keyspace,Nat.cast_pow,Nat.cast_ofNat] using! point

/-- The shared-oracle tester uses its one allowed challenge and always returns
a bit, including when the input list program aborts. -/
theorem tester_total (p : Profile) (base : Primitives) (g : ℕ) (B : ListProg p) (μ : PMF ℤ) :
    (game (profileSeed p) (slots p.n) μ
      (NoiseINDGame.experiment (Figure5CoeffPKE.model p base) 1 (tester p g B))) none = 0 := by
  rw [← NoiseINDGame.mixture_experiment]
  apply NoiseSignedAverage.mixture_total
  intro T
  rw [Figure5CoeffPKE.base_eq]
  simp_rw [fixed_tester]
  exact Figure5RevealListIND.complete _ (Figure5CoeffPKE.total p base T) _ _ _

/-- The Rényi change-of-law expression for k distinct key rows and e distinct
encryption rows; each row contributes its entire block of coefficients. -/
def transfer (p : Profile) (k e : ℕ) (x : ℝ) : ℝ :=
  let Q := NoiseOWGaussian.law (NoiseOWGaussian.scale p)
  let a := NoiseOWGaussian.order p
  (x * Real.exp (((k*(16*p.n) + e*(16*p.n+64) : ℕ) : ℝ) *
    Renyi.fullDivergence (mass (signedLaw p)) (mass Q) a)) ^ (1-1/a)

def rawSuccess (p : Profile) (base : Primitives) (g : ℕ) (B : ListProg p) : ℝ :=
  ((NoiseMixture.mixture (Figure5Expansion.tableLaw p) (fun T =>
    NoiseTape.fixed (fun d s => readSlots p d (T d s)) (recover p base g B))) (some true)).toReal

theorem gaussian_bound (p : Profile) (base : Primitives) (g : ℕ) (B : ListProg p) (k e : ℕ)
    (hk : ∀ pk c, Within (NoiseTape.weight 1 0) (B pk c) k)
    (he : ∀ pk c, Within (NoiseTape.weight 0 1) (B pk c) e) :
    rawSuccess p base g B ≤ transfer p (1+k) (1+e)
      (min 1 (gaussianAdvantage p base g B + (g:ℝ)/(2:ℝ)^(8*p.secBytes))) := by
  let Q := NoiseOWGaussian.law (NoiseOWGaussian.scale p)
  let π := NoiseFull.profileLaw p Q
  let E := NoiseMixture.mixture π (fun T => NoiseTape.fixed T (recover p base g B))
  have signed := mixed_recover_le p base g B π
  rw [NoiseINDGame.mixed_advantage] at signed
  have upper : (E (some true)).toReal ≤ min 1 (gaussianAdvantage p base g B + (g:ℝ)/(2:ℝ)^(8*p.secBytes)) := by
    exact le_min (by simpa using ENNReal.toReal_mono (by simp : (1:ℝ≥0∞) ≠ ⊤) (E.coe_le_one (some true))) signed
  have changed := Figure5Expansion.gaussian_substitution p (recover p base g B) (1+k) (1+e)
    (recovery_caps p base g B k e hk he)
  apply changed.trans
  apply Real.rpow_le_rpow (mul_nonneg ENNReal.toReal_nonneg (Real.exp_pos _).le)
    (mul_le_mul_of_nonneg_right upper (Real.exp_pos _).le)
  have ha := NoiseOWGaussian.order_gt_one p
  have pos : 0 < NoiseOWGaussian.order p := by linarith
  exact sub_nonneg.mpr ((div_le_iff₀ pos).mpr (by linarith))

end
end Frodo.Security.Figure5CoeffRecovery

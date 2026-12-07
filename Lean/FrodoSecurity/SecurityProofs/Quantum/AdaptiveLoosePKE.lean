import SecurityProofs.Quantum.AdaptiveLooseMonitor
import SecurityProofs.Quantum.Figure5.ExtractGame
import SecurityProofs.Quantum.Figure5.ExternalShared

/-! An ordinary single-challenge seeded PKE tester for arbitrary adaptive
monitored executions. Independent simulation coins include the fallback key.
The fair-bit advantage is taken after averaging over the shared expansion. -/
namespace Frodo.Security.QuantumAdaptiveLoose
open Frodo Figure5Profile Figure5QuantumCPA Figure5QuantumMonitor Figure5MixtureSecurity SHAKEMatrix
open QuantumPuncture QROM
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
set_option linter.unusedSectionVars false
set_option maxRecDepth 6500
set_option maxHeartbeats 550000
open private Figure5FreshPKE.fair_score from SecurityProofs.Figure5.FreshPKEGame
variable {p : Profile} {I T : Type} [Fintype I] [Fintype T]

structure Run (p : Profile) (I : Type) [Fintype I] where
  tree : Tree p I
  input : State I
  unit : ‖input‖=1

abbrev Family (p : Profile) (I : Type) [Fintype I] :=
  Pub p → Body p → Salt p → G₁ p → G₂ p → Field p → F p → Run p I

def observe (A : Family p I) : Figure5QuantumMonitorIND.Obs p :=
  fun pk c s g h z f m k => let u := A pk c s g h z f; hit u.tree (m,k) u.input

theorem valid (A : Family p I) : Figure5QuantumMonitorIND.Valid (observe A) := by
  intro pk c s g h z f m k
  let u := A pk c s g h z f
  have hr := hit_bounds u.tree (m,k) u.input
  exact ⟨hr.1,hr.2.trans_eq (by rw [u.unit,one_pow])⟩

def tester (A : Family p I) := Figure5QuantumMonitorIND.tester (observe A) (valid A)

def Bounded (A : Family p I) (q : ℕ) :=
  ∀ pk c s g h z f, fits (A pk c s g h z f).tree q

private theorem pair_mean (f : Secrets p → ℝ) :
    mean (flat (Field p)) (fun m => mean (flat (Field p)) (fun k => f (m,k)))=mean (flat (Secrets p)) f := by
  rw [flat_pair_mean]
  simp only [mean,flat,PMF.uniformOfFintype_apply,ENNReal.toReal_inv,ENNReal.toReal_natCast,←Finset.mul_sum,div_eq_mul_inv,mul_comm,Finset.sum_mul]

theorem dummy (pr : Ietf.Primitives) (keys : PMF (Pub p)) (A : Family p I) (q : ℕ) (cap : Bounded A q) :
    Hybrid.win (seededBranch pr keys (tester A) false) ≤ blindLoss p q := by
  apply Figure5QuantumMonitorIND.dummy_branch pr keys _ (valid A)
  intro pk c s g h z f
  let u := A pk c s g h z f
  have bound := blind u.tree q (cap pk c s g h z f) u.input
  rw [u.unit,one_pow,mul_one] at bound
  exact (pair_mean (fun t => hit u.tree t u.input)).le.trans bound

open private Figure5QuantumCPA.atom_bind from SecurityProofs.Quantum.Figure5.QuantumRecovery

theorem avg_sqrt {J : Type} [Fintype J] (μ : PMF J) (r s a : J→ℝ) (q : ℕ) (e : ℝ)
    (pos : ∀ j,0≤a j) (each : ∀ j, |r j-s j|≤e+4*Real.sqrt ((q:ℝ)*a j)) :
    |mean μ r-mean μ s| ≤ e+4*Real.sqrt ((q:ℝ)*mean μ a) := by
  have a₀ := (QuantumPuncture.mean_abs_diff μ r s).trans (mean_mono μ fun i _ => each i)
  rw [mean_add,const_mean,mean_scale] at a₀
  have h := mean_sqrt μ (fun i => (q:ℝ)*a i) (fun i => mul_nonneg (Nat.cast_nonneg _) (pos i))
  rw [mean_scale] at h
  exact a₀.trans (add_le_add_right (mul_le_mul_of_nonneg_left h (by norm_num)) _)

def localEstimate (pr : Ietf.Primitives) (K : Figure5ExtractGame.Experiment p Bool) (A : Family p I) (q : ℕ) (e : ℝ) :=
  ∀ i, |Hybrid.win (Figure5ExtractGame.branch pr K true i)-Hybrid.win (Figure5ExtractGame.branch pr K false i)| ≤
      e+4*Real.sqrt ((q:ℝ)*Figure5QuantumMonitorIND.atChallenge pr (observe A) i)

theorem true_bound (pr : Ietf.Primitives) (keys : PMF (Pub p)) (K : Figure5ExtractGame.Experiment p Bool) (A : Family p I)
    (q : ℕ) (e : ℝ) (point : localEstimate pr K A q e) :
    |Hybrid.win (Figure5ExtractGame.game pr keys K true)-Hybrid.win (Figure5ExtractGame.game pr keys K false)| ≤
      e+4*Real.sqrt ((q:ℝ)*Hybrid.win (seededBranch pr keys (tester A) true)) := by
  let u := Figure5QuantumMonitorIND.atChallenge pr (observe A)
  have hp (i : Draw p) : 0≤u i := by
    rcases i with ⟨⟨pk,m,r⟩,⟨s,g⟩,⟨h,z,f⟩,k⟩
    exact (valid A pk _ s g h z f m k).1
  have avg := avg_sqrt (joint p keys) _ _ u q e hp point
  have val := Figure5QuantumMonitorIND.true_branch pr keys (observe A) (valid A)
  rw [Figure5ExtractGame.coupled,Figure5ExtractGame.coupled]
  change |(PMF.bind _ _ true).toReal-(PMF.bind _ _ true).toReal| ≤ _
  rw [Figure5QuantumCPA.atom_bind, Figure5QuantumCPA.atom_bind]
  exact avg.trans_eq (by rw [show Hybrid.win (seededBranch pr keys (tester A) true)=mean (joint p keys) u from val])

def mixedTester (A : Field p → Family p I) : Figure5FreshPKE.Tester p (Pub p × Field p) where
  choose := Figure5External.Shared.pick
  guess st ct := (flat (Field p)).bind fun fb => (tester (A fb)).guess st ct

private theorem mixture (pr : Ietf.Primitives) (keys : PMF (Pub p)) (A : Field p→Family p I) (b : Bool) :
    seededBranch pr keys (mixedTester A) b=(flat (Field p)).bind (fun fb => seededBranch pr keys (tester (A fb)) b) := by
  let ν := flat (Field p)
  let guess := fun fb st ct => (tester (A fb)).guess st ct
  change (keys.bind fun pk => (Figure5External.Shared.pick pk).bind fun t => (flat (Seed p)).bind fun r =>
    ν.bind fun fb => guess fb t.2.2 ((pke p pr).encrypt pk (if b then t.2.1 else t.1) r)) =
      ν.bind fun fb => keys.bind fun pk => (Figure5External.Shared.pick pk).bind fun t => (flat (Seed p)).bind fun r =>
        guess fb t.2.2 ((pke p pr).encrypt pk (if b then t.2.1 else t.1) r)
  conv_rhs => rw [PMF.bind_comm]
  congr 1; funext pk
  conv_rhs => rw [PMF.bind_comm]
  congr 1; funext t
  apply PMF.bind_comm

def sharedBranch (μ : PMF T) (pr : T→Ietf.Primitives) (keys : T→PMF (Pub p))
    (A : T→Field p→Family p I) (b : Bool) :=
  μ.bind fun t => seededBranch (pr t) (keys t) (mixedTester (A t)) b

def sharedGame (μ : PMF T) (pr : T→Ietf.Primitives) (keys : T→PMF (Pub p))
    (A : T→Field p→Family p I) := (flat Bool).bind fun b => (sharedBranch μ pr keys A b).map fun v => v==b

def sharedAdv (μ : PMF T) (pr : T→Ietf.Primitives) (keys : T→PMF (Pub p)) (A : T→Field p→Family p I) :=
  2*|Hybrid.win (sharedGame μ pr keys A)-1/2|

theorem shared_gap (μ : PMF T) (pr : T→Ietf.Primitives) (keys : T→PMF (Pub p)) (A : T→Field p→Family p I) :
    sharedAdv μ pr keys A = |Hybrid.win (sharedBranch μ pr keys A true)-Hybrid.win (sharedBranch μ pr keys A false)| := by
  let B := sharedBranch μ pr keys A
  change 2*|Hybrid.win ((flat Bool).bind fun b => (B b).map (fun v => v==b))-1/2| = _
  rw [Figure5FreshPKE.fair_score,←abs_of_nonneg (by norm_num : (0:ℝ)≤2),←abs_mul]
  apply congrArg abs
  simp only [abs_of_nonneg (by norm_num : (0:ℝ)≤2)]
  have n := (AdaptiveNoise.mass_sum (B false)).tsum_eq
  simp only [tsum_fintype,Fintype.sum_bool,AdaptiveNoise.mass] at n
  change 2*(((B false false).toReal+(B true true).toReal)/2-1/2)=(B true true).toReal-(B false true).toReal
  linarith

private theorem expected (μ : PMF T) (pr : T→Ietf.Primitives) (keys : T→PMF (Pub p)) (A : T→Field p→Family p I) (b : Bool) :
    Hybrid.win (sharedBranch μ pr keys A b) =
      mean μ (fun t => mean (flat (Field p)) fun fb => Hybrid.win (seededBranch (pr t) (keys t) (tester (A t fb)) b)) := by
  simp only [sharedBranch,mixture,Hybrid.win,Figure5QuantumCPA.atom_bind]

def sharedScore (μ : PMF T) (pr : T→Ietf.Primitives) (keys : T→PMF (Pub p))
    (K : T → Field p → Figure5ExtractGame.Experiment p Bool) (b : Bool) :=
  mean μ (fun t => mean (flat (Field p)) fun fb => Hybrid.win (Figure5ExtractGame.game (pr t) (keys t) (K t fb) b))

theorem to_pke (μ : PMF T) (pr : T→Ietf.Primitives) (keys : T→PMF (Pub p)) (K : T→Field p→Figure5ExtractGame.Experiment p Bool)
    (A : T→Field p→Family p I) (q : ℕ) (e : ℝ) (cap : ∀ t fb,Bounded (A t fb) q)
    (point : ∀ t fb,localEstimate (pr t) (K t fb) (A t fb) q e) :
    |sharedScore μ pr keys K true-sharedScore μ pr keys K false| ≤
      e+4*Real.sqrt ((q:ℝ)*(sharedAdv μ pr keys A+blindLoss p q)) := by
  let ν := flat (Field p)
  let m := fun t fb (b : Bool) => Hybrid.win (seededBranch (pr t) (keys t) (tester (A t fb)) b)
  let v := fun t fb (b : Bool) => Hybrid.win (Figure5ExtractGame.game (pr t) (keys t) (K t fb) b)
  have inner (t : T) : |mean ν (fun fb => v t fb true)-mean ν (fun fb => v t fb false)| ≤
      e+4*Real.sqrt ((q:ℝ)*mean ν (fun fb => m t fb true)) :=
    avg_sqrt ν _ _ _ q e (fun _ => ENNReal.toReal_nonneg) (fun fb => true_bound _ _ _ _ q e (point t fb))
  have pos (t : T) : 0≤mean ν (fun fb => m t fb true) := Finset.sum_nonneg fun i _ => mul_nonneg ENNReal.toReal_nonneg ENNReal.toReal_nonneg
  have outer := avg_sqrt μ _ _ _ q e pos inner
  have low (t : T) : mean ν (fun fb => m t fb false) ≤ blindLoss p q :=
    (mean_mono ν (fun fb _ => dummy (pr t) (keys t) (A t fb) q (cap t fb))).trans_eq (const_mean ..)
  have bound := (mean_mono μ (fun t _ => low t)).trans_eq (const_mean ..)
  have lhs := expected μ pr keys A true
  have rhs := expected μ pr keys A false
  have trueLe : mean μ (fun t => mean ν (fun fb => m t fb true)) ≤ sharedAdv μ pr keys A+blindLoss p q := by
    rw [←lhs,shared_gap]
    rw [←rhs] at bound
    linarith [le_abs_self (Hybrid.win (sharedBranch μ pr keys A true)-Hybrid.win (sharedBranch μ pr keys A false))]
  exact outer.trans (add_le_add_right (mul_le_mul_of_nonneg_left (Real.sqrt_le_sqrt
    (mul_le_mul_of_nonneg_left trueLe (Nat.cast_nonneg q))) (by norm_num)) _)

end
end Frodo.Security.QuantumAdaptiveLoose

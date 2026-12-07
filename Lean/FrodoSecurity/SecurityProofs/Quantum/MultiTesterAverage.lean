import SecurityProofs.Quantum.MultiSingleTester

/-! A randomized family of testers with the same plaintext selection is
itself one seeded PKE tester, with the family index drawn in its guess. -/
namespace Frodo.Security.QuantumMultiSecurity
open Frodo Figure5Profile Figure5QuantumCPA Figure5MeasuredCCA Figure5MixtureSecurity
open QuantumMultiSource QuantumMultiCoins QuantumPuncture SHAKEMatrix Figure5Expansion QuantumAdaptiveLoose
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
set_option linter.unusedSectionVars false
set_option maxHeartbeats 350000
set_option maxRecDepth 6000
variable {p : Profile} {I : Type} [Fintype I]

def trial (base : Ietf.Primitives) (D : Tester p) (b : Bool) : PMF Bool :=
  (tableLaw p).bind fun T => let pr := primitives p base T
    seededBranch pr (seededKeys p pr) (D T) b

def score (base : Ietf.Primitives) (D : Tester p) (b : Bool) := Hybrid.win (trial base D b)

open private Figure5FreshPKE.fair_score from SecurityProofs.Figure5.FreshPKEGame

theorem advantage_gap (base : Ietf.Primitives) (D : Tester p) :
    testerAdv base D = |score base D true-score base D false| := by
  let B := trial base D
  change 2*|Hybrid.win ((flat Bool).bind fun b => (B b).map (fun v=>v==b))-1/2| = _
  rw [Figure5FreshPKE.fair_score,←abs_of_nonneg (by norm_num : (0:ℝ)≤2),←abs_mul]
  apply congrArg abs
  simp only [abs_of_nonneg (by norm_num : (0:ℝ)≤2)]
  have n := (AdaptiveNoise.mass_sum (B false)).tsum_eq
  simp only [tsum_fintype,Fintype.sum_bool,AdaptiveNoise.mass] at n
  change 2*(((B false false).toReal+(B true true).toReal)/2-1/2)=(B true true).toReal-(B false true).toReal
  linarith

def mixed (μ : PMF I) (D : I→Tester p) : Tester p := fun T =>
  ⟨Figure5External.Shared.pick,fun st ct => μ.bind fun i => (D i T).guess st ct⟩

private theorem seeded_mix (pr : Ietf.Primitives) (keys : PMF (Pub p)) (μ : PMF I) (D : I→Tester p)
    (T : Table p) (b : Bool) (picks : ∀i, (D i T).choose=Figure5External.Shared.pick) :
    seededBranch pr keys (mixed μ D T) b=μ.bind (fun i => seededBranch pr keys (D i T) b) := by
  simp only [seededBranch,picks]
  conv_rhs => rw [PMF.bind_comm]
  congr 1;funext pk
  conv_rhs => rw [PMF.bind_comm]
  congr 1;funext t
  exact PMF.bind_comm _ _ _

open private Figure5QuantumCPA.atom_bind from SecurityProofs.Quantum.Figure5.QuantumRecovery
theorem mean_score (base : Ietf.Primitives) (μ : PMF I) (D : I→Tester p) (b : Bool)
    (picks : ∀i T, (D i T).choose=Figure5External.Shared.pick) :
    mean μ (fun i => score base (D i) b) = score base (mixed μ D) b := by
  have eq : trial base (mixed μ D) b=μ.bind (fun i=>trial base (D i) b) := by
    unfold trial
    simp_rw [seeded_mix _ _ _ _ _ _ (fun i => picks i _)]
    apply PMF.bind_comm
  unfold score Hybrid.win
  rw [eq,Figure5QuantumCPA.atom_bind]

private theorem mean_minus (μ : PMF I) (x y : I→ℝ) :
    mean μ (fun i => x i-y i)=mean μ x-mean μ y := by
  simp only [mean,mul_sub,Finset.sum_sub_distrib]

theorem mean_advantage (base : Ietf.Primitives) (μ : PMF I) (D : I → Tester p) (β : ℝ)
    (picks : ∀i T, (D i T).choose=Figure5External.Shared.pick)
    (low : ∀i,score base (D i) false≤β) :
    mean μ (fun i => testerAdv base (D i)) ≤ testerAdv base (mixed μ D)+2*β := by
  simp only [advantage_gap]
  have point (i : I) : |score base (D i) true-score base (D i) false| ≤
      (score base (D i) true-score base (D i) false)+2*β := by
    have t : 0≤score base (D i) true := ENNReal.toReal_nonneg
    have f : 0≤score base (D i) false := ENNReal.toReal_nonneg
    exact abs_le.mpr ⟨by linarith [low i],by linarith [low i]⟩
  apply (mean_mono μ fun i _ => point i).trans
  rw [mean_add,mean_minus,const_mean,mean_score _ _ _ _ picks,mean_score _ _ _ _ picks]
  exact add_le_add_left (le_abs_self _) _

theorem mean_bound (μ : PMF I) (B : QROM.Budget) (e : I → ℝ) (nn : ∀i,0≤e i) :
    mean μ (fun i=>Loose.Context.bound p B (e i)) ≤ Loose.Context.bound p B (mean μ e) := by
  let q := B.q+B.qF
  let β := blindLoss p q
  have low : 0≤β := by unfold β blindLoss;positivity
  have h := mean_sqrt μ (fun i => (q:ℝ)*(e i+β)) (fun i => mul_nonneg (Nat.cast_nonneg _) (add_nonneg (nn i) low))
  rw [mean_scale,mean_add,const_mean] at h
  simp only [Loose.Context.bound,mean_add,mean_scale,const_mean]
  exact add_le_add_left (add_le_add_right (mul_le_mul_of_nonneg_left h (by norm_num)) _) _

end
end Frodo.Security.QuantumMultiSecurity

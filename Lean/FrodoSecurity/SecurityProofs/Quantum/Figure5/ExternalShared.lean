import SecurityProofs.Quantum.Figure5.ExternalCPA

/-! A single tester for seeded PKE with a shared public expansion. Its
choice of messages is independent of the implicit-rejection key, which is
sampled privately when the test receives its ciphertext. -/
namespace Frodo.Security.Figure5External.Shared
open Frodo Figure5Profile Figure5QuantumCPA Figure5MixtureSecurity SHAKEMatrix QROM
open Figure5ExtractSchedule (Family publicReads experiment)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
set_option maxRecDepth 6500
set_option maxHeartbeats 350000
set_option linter.unusedSectionVars false
variable {p : Profile}
open private Figure5External.win_exp from SecurityProofs.Quantum.Figure5.ExternalCPA
open private Figure5QuantumCPA.atom_bind from SecurityProofs.Quantum.Figure5.QuantumRecovery
open private Figure5FreshPKE.fair_score from SecurityProofs.Figure5.FreshPKEGame

private theorem avg {I : Type} [Fintype I] (μ : PMF I) (r s u : I → ℝ) (q : ℕ) (e : ℝ)
    (hu : ∀ i,0≤u i) (h : ∀ i, |r i-s i|≤e+2*Real.sqrt ((q:ℝ)*u i)) :
    |mean μ r-mean μ s| ≤ e+2*Real.sqrt ((q:ℝ)*mean μ u) := by
  have tri := (QuantumPuncture.mean_abs_diff μ r s).trans (mean_mono μ fun t _ => h t)
  rw [mean_add,const_mean,mean_scale] at tri
  have root := mean_sqrt μ (fun i => (q:ℝ)*u i) (fun i => mul_nonneg (Nat.cast_nonneg q) (hu i))
  rw [mean_scale] at root
  exact tri.trans (add_le_add_right (mul_le_mul_of_nonneg_left root (by norm_num)) _)

private theorem to_true (pr : Ietf.Primitives) (keys : PMF (Pub p))
    (K : Figure5ExtractGame.Experiment p Bool) {I : Type} [Fintype I]
    (B : Figure5ExtractMonitor.Family p I) (q : ℕ) (e : ℝ)
    (localGap : ∀ i, |Hybrid.win (Figure5ExtractGame.branch pr K true i)-Hybrid.win
      (Figure5ExtractGame.branch pr K false i)| ≤ e+2*Real.sqrt ((q:ℝ)*Figure5QuantumMonitorIND.atChallenge
      pr (Figure5ExtractMonitor.observe B) i)) :
    |Hybrid.win (Figure5ExtractGame.game pr keys K true)-Hybrid.win (Figure5ExtractGame.game pr keys K false)| ≤
      e+2*Real.sqrt ((q:ℝ)*Hybrid.win (seededBranch pr keys (Figure5ExtractMonitor.tester B) true)) := by
  let u := Figure5QuantumMonitorIND.atChallenge pr (Figure5ExtractMonitor.observe B)
  have pos (i : Draw p) : 0≤u i := by
    rcases i with ⟨⟨pk,m,r⟩,⟨s,g⟩,⟨h,z,f⟩,k⟩
    exact (Figure5ExtractMonitor.observe_valid B pk _ s g h z f m k).1
  have h := avg (joint p keys) (fun i => Hybrid.win (Figure5ExtractGame.branch pr K true i))
    (fun i => Hybrid.win (Figure5ExtractGame.branch pr K false i)) u q e pos localGap
  have w := Figure5QuantumMonitorIND.true_branch pr keys (Figure5ExtractMonitor.observe B) (Figure5ExtractMonitor.observe_valid B)
  rw [Figure5ExtractGame.coupled,Figure5ExtractGame.coupled]
  change |(PMF.bind _ _ true).toReal-(PMF.bind _ _ true).toReal| ≤ _
  rw [Figure5QuantumCPA.atom_bind, Figure5QuantumCPA.atom_bind]
  exact h.trans_eq (by rw [show Hybrid.win (seededBranch pr keys (Figure5ExtractMonitor.tester B) true)=mean (joint p keys) u from w])

local instance (priority := 2000) deriveEq (p : Profile) : DecidableEq (Derive p) := Classical.typeDecidableEq _
variable {Z T : Type} [Fintype Z] [LinearOrder (Derive p)] [Fintype T]

private theorem true_bound (pr : Ietf.Primitives) (keys : PMF (Pub p)) (fb : Field p) (A : Family p Z)
    (q : ℕ) (cap : ∀ pk c s z dig,publicReads (A pk c s z dig).instructions ≤ q) (fresh : Fresh pr fb A) :
    let game := Figure5ExtractGame.game pr keys (experiment pr fb A)
    |Hybrid.win (game true)-Hybrid.win (game false)| ≤ 2*Real.sqrt (2/(Fintype.card (Pair p):ℝ)) +
      2*Real.sqrt ((q:ℝ)*Hybrid.win (seededBranch pr keys (Figure5External.tester pr fb A) true)) := by
  intro game
  apply to_true pr keys (experiment pr fb A) (reference pr fb A) q
  intro i
  rcases i with ⟨⟨pk,m,r⟩,⟨s,g⟩,⟨_,z,f⟩,k⟩
  let c := (pke p pr).encrypt pk m r
  let C := A pk c s z (g pk)
  have e := point pr pk g f m s (r,k) z fb C (fresh pk m r s g z f k)
  simp only [Figure5ExtractGame.branch,if_true,if_false,Bool.false_eq_true,Figure5External.win_exp]
  apply e.trans; apply add_le_add_right; apply mul_le_mul_of_nonneg_left _ (by norm_num); apply Real.sqrt_le_sqrt
  change (publicReads C.instructions:ℝ)*_ ≤ (q:ℝ)*_
  exact mul_le_mul_of_nonneg_right (Nat.cast_le.mpr (cap pk c s z (g pk))) (Figure5ExtractMonitor.hit_nonneg ..)

def pick (pk : Pub p) : PMF (Field p × Field p × Pub p × Field p) := (flat (Field p)).map fun m => (Vector.replicate p.secBytes 0,m,pk,m)

def monitor (pr : Ietf.Primitives) (A : Field p → Family p Z) : Figure5FreshPKE.Tester p (Pub p × Field p) where
  choose := pick (p:=p)
  guess st ct := (flat (Field p)).bind fun fb => (Figure5External.tester pr fb (A fb)).guess st ct

private theorem mix_branch (pr : Ietf.Primitives) (keys : PMF (Pub p)) (A : Field p → Family p Z) (b : Bool) :
    seededBranch pr keys (monitor pr A) b = (flat (Field p)).bind (fun fb => seededBranch pr keys (Figure5External.tester pr fb (A fb)) b) := by
  let ν := flat (Field p)
  let guess := fun fb st ct => (Figure5External.tester pr fb (A fb)).guess st ct
  change (keys.bind fun pk => (pick pk).bind fun t => (flat (Seed p)).bind fun r =>
    ν.bind fun fb => guess fb t.2.2 ((pke p pr).encrypt pk (if b then t.2.1 else t.1) r)) =
      ν.bind fun fb => keys.bind fun pk => (pick pk).bind fun t => (flat (Seed p)).bind fun r =>
        guess fb t.2.2 ((pke p pr).encrypt pk (if b then t.2.1 else t.1) r)
  conv_rhs => rw [PMF.bind_comm]
  congr 1; funext pk
  conv_rhs => rw [PMF.bind_comm]
  congr 1; funext t
  apply PMF.bind_comm

def pkeBranch (μ : PMF T) (pr : T → Ietf.Primitives) (keys : T → PMF (Pub p))
    (A : T → Field p → Family p Z) (b : Bool) : PMF Bool :=
  μ.bind fun t => seededBranch (pr t) (keys t) (monitor (pr t) (A t)) b

def game (μ : PMF T) (pr : T → Ietf.Primitives) (keys : T → PMF (Pub p))
    (A : T → Field p → Family p Z) : PMF Bool :=
  (flat Bool).bind fun b => (pkeBranch μ pr keys A b).map (fun v => v==b)

def advantage (μ : PMF T) (pr : T → Ietf.Primitives) (keys : T → PMF (Pub p))
    (A : T → Field p → Family p Z) : ℝ := 2*|Hybrid.win (game μ pr keys A)-1/2|

theorem gap (μ : PMF T) (pr : T → Ietf.Primitives) (keys : T → PMF (Pub p)) (A : T → Field p → Family p Z) :
    advantage μ pr keys A = |Hybrid.win (pkeBranch μ pr keys A true)-Hybrid.win (pkeBranch μ pr keys A false)| := by
  let B := pkeBranch μ pr keys A
  change 2*|Hybrid.win ((flat Bool).bind fun b => (B b).map (fun v => v==b))-1/2| = _
  rw [Figure5FreshPKE.fair_score,←abs_of_nonneg (by norm_num : (0:ℝ)≤2),←abs_mul]
  apply congrArg abs
  simp only [abs_of_nonneg (by norm_num : (0:ℝ)≤2)]
  have norm := (AdaptiveNoise.mass_sum (B false)).tsum_eq
  simp only [tsum_fintype,Fintype.sum_bool,AdaptiveNoise.mass] at norm
  change 2*(((B false false).toReal+(B true true).toReal)/2-1/2)=(B true true).toReal-(B false true).toReal
  linarith

private theorem expected (μ : PMF T) (pr : T → Ietf.Primitives) (keys : T → PMF (Pub p))
    (A : T → Field p → Family p Z) (b : Bool) :
    Hybrid.win (pkeBranch μ pr keys A b) = mean μ (fun t => mean (flat (Field p)) fun fb =>
      Hybrid.win (seededBranch (pr t) (keys t) (Figure5External.tester (pr t) fb (A t fb)) b)) := by
  simp only [pkeBranch,mix_branch,Hybrid.win,Figure5QuantumCPA.atom_bind]

def score (μ : PMF T) (pr : T → Ietf.Primitives) (keys : T → PMF (Pub p))
    (A : T → Field p → Family p Z) (b : Bool) : ℝ :=
  mean μ (fun t => mean (flat (Field p)) fun fb =>
    Hybrid.win (Figure5ExtractGame.game (pr t) (keys t) (experiment (pr t) fb (A t fb)) b))

theorem amended (μ : PMF T) (pr : T → Ietf.Primitives) (keys : T → PMF (Pub p)) (A : T → Field p → Family p Z)
    (b : Budget) (q : ℕ) (pos : 0<q) (cap : ∀ t fb pk c s z dig,publicReads ((A t fb) pk c s z dig).instructions ≤ q)
    (fresh : ∀ t fb, Fresh (pr t) fb (A t fb)) (depth : q≤b.depth) (queries : q≤b.totalQueries)
    (messages : (b.messages:ℕ)=Fintype.card (Field p)) :
    |score μ pr keys A true-score μ pr keys A false| ≤ cpaBound b (advantage μ pr keys A) := by
  let ν := flat (Field p)
  let m := fun t fb (v : Bool) => Hybrid.win (seededBranch (pr t) (keys t) (Figure5External.tester (pr t) fb (A t fb)) v)
  let s := fun t fb (v : Bool) => Hybrid.win (Figure5ExtractGame.game (pr t) (keys t) (experiment (pr t) fb (A t fb)) v)
  let β := 4*(q:ℝ)/(Fintype.card (Field p):ℝ)
  let E := 2*Real.sqrt (2/(Fintype.card (Pair p):ℝ))
  have nn (t fb) : 0 ≤ m t fb true := ENNReal.toReal_nonneg
  have inner (t : T) : |mean ν (fun fb => s t fb true)-mean ν (fun fb => s t fb false)| ≤
      E+2*Real.sqrt ((q:ℝ)*mean ν (fun fb => m t fb true)) :=
    avg ν _ _ _ q E (nn t) (fun fb => true_bound (pr t) (keys t) fb (A t fb) q (cap t fb) (fresh t fb))
  have nni (t : T) : 0 ≤ mean ν (fun fb => m t fb true) := by
    rw [←const_mean ν 0]; exact mean_mono ν (fun fb _ => nn t fb)
  have outer := avg μ _ _ _ q E nni inner
  change |score μ pr keys A true-score μ pr keys A false| ≤ E+2*Real.sqrt ((q:ℝ)*_) at outer
  have low (t fb) : m t fb false ≤ β := by
    apply Figure5QuantumMonitorIND.dummy_branch (pr t) (keys t) _ (Figure5ExtractMonitor.observe_valid (reference (pr t) fb (A t fb)))
    intro pk c s' g h z f
    let R := reference (pr t) fb (A t fb) pk c s' g h z f
    apply (Figure5ExtractMonitor.blind R.address R.gates R.oracle R.input R.unit).trans
    have n : R.gates.length≤q := by
      simpa only [R,reference,layer_count] using cap t fb pk c s' z (g pk)
    exact div_le_div_of_nonneg_right (mul_le_mul_of_nonneg_left (Nat.cast_le.mpr n) (by norm_num)) (Nat.cast_nonneg _)
  have meanLow (t : T) : mean ν (fun fb => m t fb false) ≤ β :=
    (mean_mono ν (fun fb _ => low t fb)).trans_eq (const_mean ..)
  have low' : Hybrid.win (pkeBranch μ pr keys A false) ≤ β := by
    rw [expected]; exact (mean_mono μ (fun t _ => meanLow t)).trans_eq (const_mean ..)
  have trueLe : mean μ (fun t => mean ν (fun fb => m t fb true)) ≤ advantage μ pr keys A + β := by
    rw [←expected,gap]
    linarith [le_abs_self (Hybrid.win (pkeBranch μ pr keys A true)-Hybrid.win (pkeBranch μ pr keys A false))]
  apply outer.trans
  apply le_trans (add_le_add_right (mul_le_mul_of_nonneg_left
    (Real.sqrt_le_sqrt (mul_le_mul_of_nonneg_left trueLe (Nat.cast_nonneg q))) (by norm_num)) _)
  exact Figure5ExtractArithmetic.positive p b q q _ _ depth queries pos pos messages (mul_nonneg (by norm_num) (abs_nonneg _)) le_rfl

end
end Frodo.Security.Figure5External.Shared

import SecurityProofs.Shared.AdaptiveNoise
import SecurityProofs.AppendixC.Lemma4

/-! Average the two classic game reductions over a secret shared setup table.
Averaging is applied to each search solver before changing the coefficient law.
The adversary and the oracle simulations may use the same setup table. -/
namespace Frodo.Security.NoiseMixture
open OracleComp USimulation Games Lemma4Reduction UChallengeGame UKeySeparation Lemma4MultiUser
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false

variable {T : Type}

def avg (μ : PMF T) (f : T → ℝ) := ∑' t, (μ t).toReal * f t

def atom (p : ProbComp Bool) := (probOutput p true).toReal

theorem atom_range (p : ProbComp Bool) : atom p ∈ Set.Icc 0 1 :=
  ⟨ENNReal.toReal_nonneg, by
    simpa [atom] using ENNReal.toReal_mono (by simp : (1:ℝ≥0∞) ≠ ⊤) (probOutput_le_one (oa:=p) (x:=true))⟩

theorem sum_bounded (μ : PMF T) (f : T → ℝ) (hf : ∀ t, f t ∈ Set.Icc 0 1) :
    HasSum (fun t => (μ t).toReal * f t) (avg μ f) :=
  (Summable.of_nonneg_of_le (fun t => mul_nonneg ENNReal.toReal_nonneg (hf t).1)
    (fun t => mul_le_of_le_one_right ENNReal.toReal_nonneg (hf t).2)
    (AdaptiveNoise.mass_sum μ).summable).hasSum

theorem avg_mono (μ : PMF T) {f g : T → ℝ} (hf : ∀ t, f t ∈ Set.Icc 0 1)
    (hg : ∀ t, g t ∈ Set.Icc 0 1) (le : ∀ t, f t ≤ g t) : avg μ f ≤ avg μ g :=
  (sum_bounded μ f hf).summable.tsum_le_tsum
    (fun t => mul_le_mul_of_nonneg_left (le t) ENNReal.toReal_nonneg) (sum_bounded μ g hg).summable

def mixture (μ : PMF T) (game : T → ProbComp Bool) : PMF (Option Bool) :=
  μ.bind fun t => (evalDist (game t)).run

theorem mixed_win (μ : PMF T) (g : T → ProbComp Bool) :
    ((mixture μ g) (some true)).toReal = avg μ (fun t => atom (g t)) := by
  rw [mixture,PMF.bind_apply,ENNReal.tsum_toReal_eq (fun t => ENNReal.mul_ne_top (μ.apply_ne_top _)
    ((evalDist (g t)).run.apply_ne_top _))]
  simp [avg,atom,ENNReal.toReal_mul,probOutput]

private theorem average_bound (μ : PMF T) (g : T → ProbComp Bool)
    (f₁ f₂ d : T → ℝ) (h₁ : ∀ t, f₁ t ∈ Set.Icc 0 1)
    (h₂ : ∀ t, f₂ t ∈ Set.Icc 0 1) (hd : ∀ t, d t ∈ Set.Icc 0 1)
    (a b n e : ℝ) (h : ∀ t, 2*|atom (g t)-1/2| ≤ a*f₁ t+b*f₂ t+n*d t+e) :
    2*|((mixture μ g) (some true)).toReal-1/2| ≤
      a*avg μ f₁+b*avg μ f₂+n*avg μ d+e := by
  rw [mixed_win]
  have tot := AdaptiveNoise.mass_sum μ
  have rhs := ((((sum_bounded μ f₁ h₁).mul_left a).add
    ((sum_bounded μ f₂ h₂).mul_left b)).add ((sum_bounded μ d hd).mul_left n)).add (tot.mul_left e)
  have sw := (sum_bounded μ _ (fun t => atom_range (g t))).mul_left 2
  have point (t) := abs_le.mp (show |2*atom (g t)-1| ≤ a*f₁ t+b*f₂ t+n*d t+e by
    have id : 2*atom (g t)-1 = 2*(atom (g t)-1/2) := by ring
    rw [id,abs_mul,abs_of_pos (by norm_num : (0:ℝ)<2)]
    exact h t)
  have sum_le {f g : T → ℝ} {x y : ℝ} (fx : HasSum f x) (gy : HasSum g y) (le : ∀ t, f t ≤ g t) : x ≤ y := by
    rw [← fx.tsum_eq, ← gy.tsum_eq]; exact fx.summable.tsum_le_tsum le gy.summable
  have up := sum_le (sw.sub tot) rhs (fun t => by
    dsimp [AdaptiveNoise.mass]; nlinarith only [mul_nonneg (ENNReal.toReal_nonneg (a:=μ t))
      (sub_nonneg.mpr (point t).2)])
  have lo := sum_le (tot.sub sw) rhs (fun t => by
    dsimp [AdaptiveNoise.mass]; nlinarith only [mul_nonneg (ENNReal.toReal_nonneg (a:=μ t))
      (show 0 ≤ a*f₁ t+b*f₂ t+n*d t+e + (2*atom (g t)-1) by linarith [(point t).1])])
  rw [show 2*|avg μ (fun t => atom (g t))-1/2| = |2*avg μ (fun t => atom (g t))-1| by
    rw [show |2*avg μ (fun t => atom (g t))-1| = |2*(avg μ (fun t => atom (g t))-1/2)| by congr 1; ring, abs_mul,abs_of_pos (by norm_num : (0:ℝ)<2)], abs_le]
  constructor <;> linarith

variable {PK SK C M S R K : Type}
  [Fintype PK] [Fintype SK] [Fintype C] [Fintype M] [Fintype S] [Fintype R] [Fintype K]
  [DecidableEq C] [DecidableEq M] [DecidableEq S] [DecidableEq R]
  [Nonempty M] [Nonempty S] [Nonempty R] [Nonempty K] [SelectableType R] [SelectableType K]
  [∀ j, SelectableType ((STU.Oracles M S C R K).range j)]

def cca (P : STU.Base PK SK C M R) (c : ℕ) (A : Attack u PK M S C R K) :=
  runROM (indCCA (STU.u (STU.st P)) u c A)

def selectOW (P : STU.Base PK SK C M R) (c : ℕ) (dummy : M) (A : Attack u PK M S C R K) [NeZero u] :=
  ow (K:=K) P c (USelectLazy.solver P c dummy A)

def crossOW (P : STU.Base PK SK C M R) :=
  ow (K:=K) P 1 (pairSolver (S:=S) P)

theorem delta_range (P : STU.Base PK SK C M R) (h : probFailure P.keygen = 0) :
    (STSecret.oneKeyFailure P h).toReal ∈ Set.Icc 0 1 :=
  ⟨ENNReal.toReal_nonneg,by
    simpa using ENNReal.toReal_mono (by simp : (1:ℝ≥0∞) ≠ ⊤) (STSecret.oneKeyFailure_le_one P h)⟩

/-- A single hidden setup is sampled once and shared throughout both
Figure 4 branches. The right side averages the two actual Figure 6 games
and worst-message correctness over that same setup distribution. -/
theorem mixed_cca {u : ℕ} [NeZero u] (μ : PMF T) (P : T → STU.Base PK SK C M R)
    (total : ∀ t, probFailure (P t).keygen = 0) (c qF qD : ℕ) (dummy : M)
    (A : T → Attack u PK M S C R K)
    (hf : ∀ t pub, Within UQueryExtraction.fCost (A t pub) qF)
    (hd : ∀ t pub, Within UQueryExtraction.dCost (A t pub) qD)
    (ok : ∀ t, probFailure (cca (P t) c (A t)) = 0) :
    let p := UCandidateMachine.knownLimit u qF qD
    2*|((mixture μ (fun t => cca (P t) c (A t))) (some true)).toReal - 1/2| ≤
      (u:ℝ)*avg μ (fun t => selectOW (P t) c dummy (A t)) +
      ((c*u*(u-1):ℕ):ℝ)*avg μ (fun t => crossOW (S:=S) (K:=K) (P t)) +
      ((u*c:ℕ):ℝ)*avg μ (fun t => (STSecret.oneKeyFailure (P t) (total t)).toReal) +
      (((u*p:ℕ):ℝ)/Fintype.card M + guessingTerm u c qD (Fintype.card M) (Fintype.card S)) := by
  apply average_bound
  · intro t; apply atom_range
  · intro t; apply atom_range
  · exact fun t => delta_range _ _
  · intro t
    have le := Lemma4.multiuser_to_owPCA (P t) (total t) c qF qD dummy (A t) (hf t) (hd t) (ok t)
    have b := (Games.indAdvantage_eq (cca (P t) c (A t)) (ok t)).symm.le.trans le
    exact b.trans_eq (by unfold selectOW crossOW; ring)

end
end Frodo.Security.NoiseMixture

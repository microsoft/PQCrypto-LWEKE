import SecurityProofs.AppendixC.UEmbedSolver
import SecurityProofs.AppendixC.UCCAAverage
import SecurityProofs.AppendixC.UTwoKeys

/-! Average over the externally embedded user and commuting independent
private draws with the shared oracle table. -/
namespace Frodo.Security.UCandidateAverage
open Games OracleSpec OracleComp UCCAAverage DeferredSampling UChallenge UAfterChallengeST UChallengeGame
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false

theorem expect_le [Fintype X] (p : ProbComp X) (f h : X → ℝ) (le : ∀ x, f x ≤ h x) :
    expect p f ≤ expect p h := Finset.sum_le_sum (fun x _ => mul_le_mul_of_nonneg_left (le x) ENNReal.toReal_nonneg)

theorem expect_affine [Fintype X] (p : ProbComp X) (ok : probFailure p = 0) (f : X → ℝ) (a b : ℝ) :
    expect p (fun x => a*f x+b) = a*expect p f+b := by
  calc
    _ = a*expect p f+expect p (fun _ => b) := by
      simp only [expect,mul_add,Finset.sum_add_distrib,Finset.mul_sum,mul_left_comm]
    _ = _ := by rw [expect_const _ ok]

theorem mean_affine [Fintype X] [Nonempty X] (f : X → ℝ) (a b : ℝ) :
    mean (fun x => a*f x+b) = a*mean f+b := by
  calc _ = mean (fun x => a*f x) + mean (fun _ : X => b) := UCCAAverage.mean_add _ _
       _ = _ := by rw [mean_const]; simp only [mean,← Finset.mul_sum,mul_div_assoc]

theorem mean_sum [Fintype X] [Fintype J] (v : X → J → ℝ) :
    mean (fun x => ∑ j, v x j) = ∑ j, mean (fun x => v x j) := by
  simp only [mean,← Finset.sum_div]; rw [Finset.sum_comm]

variable {PK SK M S C R K : Type} [Fintype PK] [Fintype SK] [Fintype M] [Fintype S] [Fintype C]
  [Fintype R] [Fintype K] [DecidableEq M] [DecidableEq C] [DecidableEq S] [DecidableEq R]
  [Nonempty M] [Nonempty S] [Nonempty K] [Nonempty R] [SelectableType K]

private theorem coin_play (P : STU.Base PK SK C M R) (g : M × S → R) (keys : Fin 1 → PK × SK)
    (d : ProbComp X) (k : X → OracleComp (Short M S C R) (Fin 1 × M)) (h : Hist 1 c M) :
    fixed g (STSecret.play P true keys (privateDraw d >>= k) h) =
      (d >>= fun x => fixed g (STSecret.play P true keys (k x) h)) := by
  induction d using OracleComp.inductionOn with
  | pure | failure => rfl
  | query_bind n x f ih =>
    change fixed g (UChallenge.coin n x >>= _) = ((OracleComp.lift (query (spec:=unifSpec) n x) >>= _) >>= _)
    rw [fb_coin,bind_assoc]
    exact congrArg (fun v => OracleComp.lift (query (spec:=unifSpec) n x) >>= v) (funext ih)

/-- Choose which source user receives the one external challenge interface. -/
def choose {J : Type} [Fintype J] [Nonempty J] (B : J → Lemma2.Attacker 1 PK M S C R) :
    Lemma2.Attacker 1 PK M S C R := fun pub => do
  let j ← privateDraw (uniform J)
  B j pub

def fixedMass (P : STU.Base PK SK C M R) (g : M × S → R) (c : ℕ) (B : Lemma2.Attacker 1 PK M S C R) :=
  (probOutput (fixed g (STSecret.game P true 1 c B)) true).toReal

theorem mixture {J : Type} [Fintype J] [Nonempty J] (P : STU.Base PK SK C M R) (g : M × S → R)
    (c : ℕ) (B : J → Lemma2.Attacker 1 PK M S C R) :
    fixedMass P g c (choose B) = mean (fun j => fixedMass P g c (B j)) := by
  unfold fixedMass STSecret.game
  simp only [STEventTrace.lift_keys,UQueryExtraction.fixed_draw,choose,coin_play,
    bind_mass (STEventTrace.keys P.keygen 1),uniform_mass]
  exact (mean_expect _ _).symm

def atUser {u q : ℕ} [NeZero q] (P : STU.Base PK SK C M R) (g : M × S → R) (j : Fin u)
    (cap : ℕ) (dummy : M) (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool) :=
  fixedMass P g cap (UEmbedSolver.solverAt (q:=q) P j cap dummy A)

theorem target_mixture {u q : ℕ} [NeZero u] [NeZero q] (P : STU.Base PK SK C M R)
    (g : M × S → R) (cap : ℕ) (dummy : M) (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool) :
    (probOutput (fixed g (STSecret.game P true 1 cap (UEmbedSolver.solver (q:=q) P cap dummy A))) true).toReal =
      mean (fun j => atUser (q:=q) P g j cap dummy A) := by
  exact mixture P g cap (fun j => UEmbedSolver.solverAt (q:=q) P j cap dummy A)

variable [SelectableType R] [∀ j, SelectableType ((STU.Oracles M S C R K).range j)]

theorem sum_choices {u : ℕ} [NeZero u] (P : STU.Base PK SK C M R) (cap : ℕ)
    (B : Fin u → Lemma2.Attacker 1 PK M S C R) :
    mean (fun g => ∑ j, fixedMass P g cap (B j)) =
      (u:ℝ)*searchAdvantage (runROM (owPCA (STU.st (K:=K) P) 1 cap
        (fun pub => STSecret.withG (choose B pub)))) := by
  let a := fun (g : M × S → R) j => fixedMass P g cap (B j)
  rw [STSecret.game_secret]
  unfold searchAdvantage
  calc
    _ = mean (fun g => (u:ℝ)*mean (a g) + 0) := by
      apply congrArg mean; funext g
      change (∑ i, a g i) = _
      simp only [mean,Fintype.card_fin,add_zero]
      field_simp [NeZero.ne u]
    _ = (u:ℝ)*mean (fun g => mean (a g)) := (mean_affine _ _ _).trans (add_zero _)
    _ = _ := by
      apply congrArg (fun v : ℝ => (u:ℝ)*v)
      exact (congrArg mean (funext fun g => (mixture P g cap B).symm)).trans
        (MixedROM.runROM_as_mean (STSecret.game P true 1 cap (choose B)) true).symm

theorem mean_targets {u q : ℕ} [NeZero u] [NeZero q] (P : STU.Base PK SK C M R) (cap : ℕ)
    (dummy : M) (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool) :
    mean (fun g => ∑ j, atUser (q:=q) P g j cap dummy A) =
      (u:ℝ) * searchAdvantage (runROM (owPCA (STU.st (K:=K) P) 1 cap
        (fun pub => STSecret.withG (UEmbedSolver.solver (q:=q) P cap dummy A pub)))) :=
  sum_choices P cap (fun j => UEmbedSolver.solverAt (q:=q) P j cap dummy A)

end
end Frodo.Security.UCandidateAverage

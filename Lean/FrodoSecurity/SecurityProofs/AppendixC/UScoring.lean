import SecurityProofs.AppendixC.UChallengeGame
import SecurityProofs.AppendixC.UChallengeBound
import SecurityProofs.Shared.MixedROM

/-! Normalize the random challenge bit of the literal Figure 4 experiment,
retaining the mass of every failing branch. The public G table is fixed and
the public F oracle is sampled by the cached random-oracle interpreter. -/
namespace Frodo.Security.UScoring
open OracleComp OracleSpec Games UChallenge UChallengeGame DeferredSampling
open scoped ENNReal Classical
noncomputable section
set_option linter.unusedSectionVars false

private abbrev out (p : ProbComp Bool) (b : Bool) : ℝ := (probOutput p b).toReal
private abbrev abort (p : ProbComp Bool) : ℝ := (probFailure p).toReal

theorem bool_total (p : ProbComp Bool) : out p false + out p true + abort p = 1 := by
  have h := congrArg ENNReal.toReal (tsum_probOutput_add_probFailure p)
  simpa only [tsum_fintype,Fintype.sum_bool,ENNReal.toReal_add probOutput_ne_top probOutput_ne_top,
    ENNReal.toReal_add (ENNReal.add_ne_top.mpr ⟨probOutput_ne_top,probOutput_ne_top⟩) probFailure_ne_top,
    ENNReal.toReal_one,add_comm (out p true) (out p false)] using h

theorem fair (q : Bool → ProbComp Bool) (y : Bool) :
    2*out (Games.uniform Bool >>= q) y = out (q false) y + out (q true) y := by
  classical
  unfold out
  rw [probOutput_bind_eq_sum_fintype,ENNReal.toReal_sum (fun _ _ =>
    ENNReal.mul_ne_top probOutput_ne_top probOutput_ne_top)]
  simp only [Games.uniform,probOutput_uniformSelectFinset,Finset.mem_univ,if_true,
    Finset.card_univ,Fintype.card_bool,Nat.cast_ofNat,Fintype.sum_bool,
    ENNReal.toReal_mul,ENNReal.toReal_inv,ENNReal.toReal_ofNat]
  ring

private theorem point_from_dist (p q : ProbComp Bool) (h : evalDist p = evalDist q) (y : Bool) :
    out p y = out q y := congrArg (fun (d : OptionT PMF Bool) => (d.run (some y)).toReal) h

theorem score_bit (p : ProbComp Bool) (b y : Bool) :
    out ((fun g => g == b) <$> p) y = out p (if y then b else !b) := by
  unfold out
  rw [probOutput_map_eq_sum_fintype_ite]
  cases b <;> cases y <;> simp [Fintype.sum_bool]

theorem avg_linear {I : Type} [Fintype I] (f g h : I → ℝ)
    (eqn : ∀ i, 2*f i = g i + h i) : 2*mean f = mean g + mean h := by
  unfold mean
  rw [← add_div,← Finset.sum_add_distrib,← mul_div_assoc,Finset.mul_sum]
  congr 1
  exact Finset.sum_congr rfl (fun i _ => eqn i)

variable {PK SK M Salt C R K : Type} [DecidableEq C] [DecidableEq Salt] [DecidableEq M]
  [Fintype M] [Nonempty M] [Fintype C] [Fintype Salt] [Nonempty Salt] [Fintype K] [Nonempty K]
  [SelectableType K]

def score (P : STU.Base PK SK C M R) (G : M → Salt → R) (u cap : Nat)
    (A : (Fin u → PK) → OracleComp (Source u M Salt C R K) Bool) : ProbComp Bool :=
  Games.runROM (fixG G (Games.indCCA (STU.u (STU.st P)) u cap A))

private theorem eval_mixture (P : STU.Base PK SK C M R) (G : M → Salt → R)
    (F : Address M C Salt → K) (u cap : Nat) (A : (Fin u → PK) → OracleComp (Source u M Salt C R K) Bool)
    (y : Bool) :
    let p := labelled P G u cap A
    2*out (STU.evaluate G (fun m ct => F (m,ct)) (Games.indCCA (STU.u (STU.st P)) u cap A)) y =
      out (fixed F (erase false p)) (if y then false else true) +
      out (fixed F (erase true p)) (if y then true else false) := by
  intro p
  let branch := fun b => STU.evaluate G (fun m ct => F (m,ct))
    (indCCAFixed (STU.u (STU.st P)) u cap b A)
  have law : STU.evaluate G (fun m ct => F (m,ct)) (Games.indCCA (STU.u (STU.st P)) u cap A) =
      (Games.uniform Bool >>= branch) := by
    unfold Games.indCCA
    rw [STU.eval_bind]
    congr 1
    apply UChallengeGame.unif_forward
  rw [law,fair]
  have each (b : Bool) : out (branch b) y = out (fixed F (erase b p)) (if y then b else !b) :=
    (point_from_dist _ _ (fixed_branch P G F u cap b A) y).trans (score_bit _ b y)
  rw [each false,each true]
  rfl

/-- Scoring identity for either result, also counting partial adversarial programs. -/
theorem mixture (P : STU.Base PK SK C M R) (G : M → Salt → R) (u cap : Nat)
    (A : (Fin u → PK) → OracleComp (Source u M Salt C R K) Bool) (y : Bool) :
    let p := labelled P G u cap A
    2*(probOutput (score P G u cap A) y).toReal =
      (probOutput (world false p) (if y then false else true)).toReal +
      (probOutput (world true p) (if y then true else false)).toReal := by
  intro p
  unfold score world
  rw [MixedROM.runROM_as_mean,MixedROM.runROM_as_mean,MixedROM.runROM_as_mean]
  apply avg_linear
  intro F
  rw [fixed_fixG]
  exact eval_mixture P G F u cap A y

theorem signed (P : STU.Base PK SK C M R) (G : M → Salt → R) (u cap : Nat)
    (A : (Fin u → PK) → OracleComp (Source u M Salt C R K) Bool) :
    let p := labelled P G u cap A
    2*(probOutput (score P G u cap A) true).toReal - 1 =
      (probOutput (world true p) true).toReal - (probOutput (world false p) true).toReal -
      (probFailure (world false p)).toReal := by
  intro p
  have h := mixture P G u cap A true
  simp only [if_true] at h
  linarith [bool_total (world false p)]

theorem abort_eq (P : STU.Base PK SK C M R) (G : M → Salt → R) (u cap : Nat)
    (A : (Fin u → PK) → OracleComp (Source u M Salt C R K) Bool) :
    let p := labelled P G u cap A
    2*(probFailure (score P G u cap A)).toReal =
      (probFailure (world false p)).toReal + (probFailure (world true p)).toReal := by
  intro p
  have ht := mixture P G u cap A true
  have hf := mixture P G u cap A false
  simp only [if_true] at ht
  simp only [Bool.false_eq_true,if_false] at hf
  linarith [bool_total (score P G u cap A),bool_total (world false p),bool_total (world true p)]

theorem bound_with_abort (P : STU.Base PK SK C M R) (G : M → Salt → R) (u cap : Nat)
    (A : (Fin u → PK) → OracleComp (Source u M Salt C R K) Bool) :
    2*|(probOutput (score P G u cap A) true).toReal - 1/2| ≤
      (probOutput (touch (labelled P G u cap A)) true).toReal + 2*(probFailure (score P G u cap A)).toReal := by
  let p := labelled P G u cap A
  have s := signed P G u cap A
  have a := abort_eq P G u cap A
  have h := challenge_gap p
  have ar : 0 ≤ abort (world false p) := ENNReal.toReal_nonneg
  have ai : 0 ≤ abort (world true p) := ENNReal.toReal_nonneg
  have dbl (x : ℝ) : 2*|x| = |2*x| := by rw [abs_mul,abs_of_pos (by norm_num : (0:ℝ)<2)]
  rw [dbl]
  rw [show (2:ℝ)*((probOutput (score P G u cap A) true).toReal - 1/2) =
      2*(probOutput (score P G u cap A) true).toReal - 1 by ring,s]
  calc
    _ ≤ |out (world true p) true - out (world false p) true| + |abort (world false p)| := abs_sub _ _
    _ ≤ _ := by rw [abs_sub_comm,abs_of_nonneg ar]; linarith

theorem normalized_bound (P : STU.Base PK SK C M R) (G : M → Salt → R) (u cap : Nat)
    (A : (Fin u → PK) → OracleComp (Source u M Salt C R K) Bool)
    (h : probFailure (score P G u cap A) = 0) :
    Games.indAdvantage (score P G u cap A) h ≤ (probOutput (touch (labelled P G u cap A)) true).toReal := by
  simpa only [Games.indAdvantage_eq,h,ENNReal.toReal_zero,mul_zero,add_zero] using
    (bound_with_abort P G u cap A)

end
end Frodo.Security.UScoring

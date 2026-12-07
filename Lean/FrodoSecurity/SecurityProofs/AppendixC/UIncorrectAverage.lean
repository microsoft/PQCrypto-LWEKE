import SecurityProofs.AppendixC.UKeyPairBound
import SecurityProofs.AppendixC.UCCAAverage
import SecurityProofs.AppendixC.UCCAError
import SecurityProofs.AppendixC.UIncorrect

/-! Average the honest-decryption charge for all users sharing the same G
table. Each generated user's marginal is the ordinary base key law with an
independent fallback secret. -/
namespace Frodo.Security.UIncorrect
open Games OracleComp UKeySeparation DeferredSampling UCCAAverage UMultiTouch UChallengeGame
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {PK SK M S C R K : Type} [Fintype PK] [Fintype SK] [Fintype M] [Nonempty M]
  [Fintype S] [Nonempty S] [Fintype R] [Nonempty R]
  [DecidableEq C] [DecidableEq M] [DecidableEq S]

private theorem expect_bind [Fintype X] [Fintype Y] (d : ProbComp X)
    (k : X → ProbComp Y) (f : Y → ℝ) :
    expect (d >>= k) f = expect d (fun x => expect (k x) f) := by
  simp only [expect, probOutput_bind_eq_sum_fintype, ENNReal.toReal_sum (fun _ _ =>
    ENNReal.mul_ne_top probOutput_ne_top probOutput_ne_top), ENNReal.toReal_mul,
    Finset.sum_mul, Finset.mul_sum, mul_assoc]
  rw [Finset.sum_comm]

private theorem expect_ret [Fintype X] (x : X) (f : X → ℝ) : expect (pure x) f = f x := by
  simp [expect, probOutput_pure, apply_ite ENNReal.toReal, ite_mul]

private theorem single (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (i : Fin u) (f : Key PK SK M → ℝ) :
    expect (STEventTrace.keys (keyDraw P) u) (fun ks => f (ks i)) =
      expect P.keygen (fun k => expect (STU.draw M) (fun fb => f (k.1,(k.2,k.1),fb))) := by
  have mass (y) := UTwoKeys.single_law (keyDraw P) (keyDraw_total P total) i pure y
  have e : expect (STEventTrace.keys (keyDraw P) u >>= fun ks => pure (ks i)) f =
      expect (keyDraw P >>= pure) f := by
    unfold expect
    simp_rw [mass]
  simp only [expect_bind, expect_ret] at e
  rw [e, keyDraw, expect_bind]
  apply congrArg (expect P.keygen)
  funext ⟨pk,sk⟩
  simp only [expect_bind, expect_ret]

private theorem weighted_slots [Fintype X] (d : ProbComp X) (f : X → Fin u → ℝ) (v : ℝ)
    (same : ∀ i, expect d (fun x => f x i) = v) (cap : ℕ) :
    expect d (fun x => (cap:ℝ) * ∑ i, f x i) = ((cap*u:ℕ):ℝ) * v := by
  calc
    _ = (cap:ℝ) * ∑ i, expect d (fun x => f x i) := by
      unfold expect
      simp only [Finset.mul_sum]
      rw [Finset.sum_comm]
      apply Finset.sum_congr rfl
      intro i _
      exact Finset.sum_congr rfl fun x _ => by ring
    _ = _ := by simp [same, Nat.cast_mul, mul_assoc]

/-- The marginal honest-decryption risk for any selected user. -/
theorem single_risk (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (g : M × S → R) (i : Fin u) :
    expect (STEventTrace.keys (keyDraw P) u) (fun ks => risk P (fun m s => g (m,s)) ks i) =
    expect P.keygen (fun k => mean (fun m => mean (fun s =>
      UCCAError.error P g k m s))) := by
  let val := fun k : Key PK SK M => mean (fun m => mean fun s =>
    if STU.checked P (fun a b => g (a,b)) k.2.1.2 k.2.1.1 (P.enc k.1 m (g (m,s)),s) = some m
    then (0:ℝ) else 1)
  calc
    _ = expect (STEventTrace.keys (keyDraw P) u) (fun ks => val (ks i)) := by
      apply congrArg (expect _)
      funext ks
      simp only [risk, valid, sourceCt, val]
      apply congrArg mean
      funext m
      apply congrArg mean
      funext s
      split_ifs <;> simp_all
    _ = _ := by
      rw [single P total i val]
      apply congrArg (expect P.keygen)
      funext ⟨pk,sk⟩
      let w := mean (fun m => mean (fun s => UCCAError.error P g (pk,sk) m s))
      calc
        _ = expect (STU.draw M) (fun _ => w) := by
          apply congrArg (expect _)
          funext fb
          apply congrArg mean
          funext m
          apply congrArg mean
          funext s
          simp only [val, UCCAError.error]
        _ = _ := expect_const (STU.draw M) (by simp [STU.draw,Games.uniform]) w

private theorem fixed_slots (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (g : M × S → R) (u cap : ℕ) :
    expect (STEventTrace.keys (keyDraw P) u) (fun ks =>
      (cap:ℝ) * ∑ i, risk P (fun m s => g (m,s)) ks i) =
    ((cap*u:ℕ):ℝ) * expect P.keygen (fun k => mean (fun m => mean (fun s =>
      UCCAError.error P g k m s))) :=
  weighted_slots _ _ _ (single_risk P total g) cap

/-- For an arbitrary adaptive challenge and decapsulation schedule the first
incorrect public-hash touch is charged at most once per honest challenge. -/
theorem incorrect_le_failure [Fintype K] [Nonempty K] [SelectableType K]
    (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0) (u cap : ℕ)
    (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool) :
    mean (fun g : M × S → R =>
      (probEvent (diagnose (marked P (fun m s => g (m,s)) u cap A)) (hasReason .incorrect)).toReal)
      ≤ ((cap*u:ℕ):ℝ) * (STSecret.oneKeyFailure P total).toReal := by
  let w := fun g : M × S → R => expect P.keygen
    (fun k => mean fun m => mean fun s => UCCAError.error P g k m s)
  calc
    _ ≤ mean (fun g => ((cap*u:ℕ):ℝ) * w g) := by
      apply mean_le
      intro g
      exact (incorrect_risk P _ u cap A).trans_eq (fixed_slots P total g u cap)
    _ = ((cap*u:ℕ):ℝ) * mean w := by simp only [mean, ← Finset.mul_sum, mul_div_assoc]
    _ ≤ _ := mul_le_mul_of_nonneg_left (UCCAError.bound (S:=S) P total) (by positivity)

end
end Frodo.Security.UIncorrect

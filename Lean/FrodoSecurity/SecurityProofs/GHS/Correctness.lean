import SecurityProofs.GHS.BaseIND
import SecurityProofs.GHS.PointGame
import SecurityProofs.GHS.Theorem8Game

/-! Correctness of the two public-key-addressed transforms. We first
average over a fresh random function for each fixed key, plaintext and
salt. User and message maxima are taken after this conditional probability,
as in the statistical correctness definition. For the KEM, even a fixed
fallback and a fixed final hash satisfy the bound. -/
namespace Frodo.Security.GHS
open Games OracleComp UChallenge CorrectnessBudget
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false

variable {PK SK M S C R K : Type}
  [Fintype PK] [Fintype SK] [Fintype M] [Fintype S] [Fintype R]
  [DecidableEq PK] [DecidableEq M] [DecidableEq S] [DecidableEq C]
  [Nonempty S] [Nonempty R]

namespace Theorem7

theorem enc_eval (P : STU.Base PK SK C M R) (G : (PK × M) × S → R) (pk : PK) (m : M) :
    fixed G ((st P).enc pk m) =
      (do let s ← Games.uniform S
          return (P.enc pk m (G ((pk,m),s)),s)) := by
  simp only [st, Games.PKE.enc, fixed, simulateQ_bind, Function.comp_def, UChallenge.read,
    UChallengeGame.unif_forward, simulateQ_query, simulateQ_pure]
  rfl

theorem dec_eval (P : STU.Base PK SK C M R) (G : (PK × M) × S → R)
    (pk : PK) (sk : SK) (ct : C × S) :
    fixed G ((st P).dec (sk,pk) ct) =
      pure (STU.checked P (fun x t => G ((pk,x),t)) pk sk ct) := by
  cases d : P.dec sk ct.1 <;>
    simp only [st, Games.PKE.dec, d, STU.checked, Option.bind_none, Option.bind_some, fixed,
      UChallenge.read, simulateQ_query_bind, simulateQ_pure]
  all_goals rfl

/-- Conditional probability of an honest ST decoding error. -/
def error (P : STU.Base PK SK C M R) (s : S) (key : PK × SK) (m : M) : ℝ≥0∞ :=
  ∑' G : (PK × M) × S → R, PMF.uniformOfFintype _ G *
    if STU.checked P (fun x t => G ((key.1,x),t)) key.1 key.2
        (P.enc key.1 m (G ((key.1,m),s)),s) = some m then 0 else 1

theorem error_eq (P : STU.Base PK SK C M R) (s : S) (key : PK × SK) (m : M) :
    error P s key m = AdaptivePCO.loss P (PMF.uniformOfFintype R) key m := by
  let f (r : R) : ℝ≥0∞ := if P.dec key.2 (P.enc key.1 m r) = some m then 0 else 1
  simpa only [error, STU.st_correct_iff, AdaptivePCO.loss, f, PMF.uniformOfFintype_apply]
    using uniform_coordinate ((key.1,m),s) f

/-- Equality for any number of users. The conditional probability is
constant in the salt, so it holds for any independent salt distribution. -/
theorem correctness (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (u : ℕ) (s : S) :
    multiUserFailure (STSecret.keyLaw P total) (error P s) u =
    multiUserFailure (STSecret.keyLaw P total) (AdaptivePCO.loss P (PMF.uniformOfFintype R)) u := by
  rw [show error P s = _ from funext fun key => funext fun m => error_eq P s key m]

end Theorem7

namespace Theorem8

/-- The two keys in the fixed-table evaluations of encapsulation and
decapsulation. A hash collision may mask a decryption error. -/
def error [DecidableEq K] (P : STU.Base PK SK C M R) (s : S) (z : M)
    (H : PK × M → C × S → K) (key : PK × SK) (m : M) : ℝ≥0∞ :=
  ∑' G : (PK × M) × S → R, PMF.uniformOfFintype _ G *
    let ct := (P.enc key.1 m (G ((key.1,m),s)),s)
    let recovered := STU.checked P (fun x t => G ((key.1,x),t)) key.1 key.2 ct
    if H (key.1,m) ct = H (key.1,recovered.getD z) ct then 0 else 1

variable [DecidableEq K]

theorem error_le (P : STU.Base PK SK C M R) (s : S) (z : M) (H : PK × M → C × S → K)
    (key : PK × SK) (m : M) :
    error P s z H key m ≤ AdaptivePCO.loss P (PMF.uniformOfFintype R) key m := by
  rw [← Theorem7.error_eq P s key m]
  apply ENNReal.tsum_le_tsum
  intro G
  apply mul_le_mul_right
  dsimp only
  split
  · exact zero_le
  · rename_i h
    split
    · rename_i e
      exact (h (by simp [e])).elim
    · exact le_rfl

/-- A pointwise bound for all salts, fallbacks and fixed final hashes.
It also bounds the failure probability averaged over the honest messages. -/
theorem correctness (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (u : ℕ) (s : S) (z : M) (H : PK × M → C × S → K) :
    multiUserFailure (STSecret.keyLaw P total) (error P s z H) u ≤
    multiUserFailure (STSecret.keyLaw P total) (AdaptivePCO.loss P (PMF.uniformOfFintype R)) u := by
  apply Finset.sum_le_sum
  intro ks _
  apply mul_le_mul_right
  apply Finset.sup_mono_fun
  intro j _
  apply Finset.sup_mono_fun
  intro m _
  exact error_le P s z H (ks j) m

end Theorem8
end
end Frodo.Security.GHS

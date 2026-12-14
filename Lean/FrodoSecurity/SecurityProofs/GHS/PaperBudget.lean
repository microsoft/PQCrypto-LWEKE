import SecurityProofs.GHS.Delta
import SecurityProofs.GHS.GuessSolver
import SecurityProofs.GHS.FairSolver
import Mathlib.Algebra.Order.Floor.Ring

/-! Query accounting for published Theorem 8. The printed right side
allows a full OW success probability and uses absolute IND bias. Half
of the solver's probability mass therefore suffices for extraction.
Use the other half for a list of candidate messages. -/
namespace Frodo.Security.GHS.Theorem8
open Games OracleComp USimulation
open scoped Classical
noncomputable section

/-- Excess probability left after using the printed hash and birthday
terms, in units of twice the IND bias. A negative value is allowed. -/
def shortfall (u cap q qD m s : ℕ) (d : ℝ) : ℝ :=
  (u:ℝ) * cap * d +
    ((cap:ℝ) * qD - 3 * (u:ℝ) * cap.choose 2) / ((m:ℝ) * s) - (q:ℝ) / m

/-- A joint cap on direct G queries and plaintext checks. The list branch
uses one fewer check than its number of candidates. For sufficiently
large lists a success probability of 1/2 minus the error already suffices. -/
def solverLimit (u cap q qD m s : ℕ) (d : ℝ) : ℕ :=
  max q (min ((m - 1) / 2) ⌈(m:ℝ) * shortfall u cap q qD m s d⌉₊)

/-- The same public budget suffices in this parameter range. -/
theorem solverLimit_eq (u cap q qD m s : ℕ) (d : ℝ)
    (h : (m:ℝ) * shortfall u cap q qD m s d ≤ q) :
    solverLimit u cap q qD m s d = q :=
  max_eq_left (min_le_of_right_le (Nat.ceil_le.mpr h))

/-- A simple query bound independent of the precise decryption error
when the one-key error is at most 1/m and the salt space has size at least cap. -/
theorem solverLimit_le (u cap q qD m s : ℕ) (d : ℝ) (hm : 0 < m) (hs : 0 < s)
    (enough : cap ≤ s) (err : (m:ℝ) * d ≤ 1) :
    solverLimit u cap q qD m s d ≤ max q (u * cap + qD) := by
  apply max_le_max le_rfl
  apply min_le_of_right_le
  apply Nat.ceil_le.mpr
  have mpos : 0 < (m:ℝ) := by exact_mod_cast hm
  have spos : 0 < (s:ℝ) := by exact_mod_cast hs
  have dec : ((cap:ℝ) * qD - 3 * (u:ℝ) * cap.choose 2) / s ≤ (qD:ℝ) := by
    rw [div_le_iff₀ spos, mul_comm (qD:ℝ)]
    exact (sub_le_self _ (by positivity)).trans
      (mul_le_mul_of_nonneg_right (by exact_mod_cast enough) (by positivity))
  have fail := mul_le_mul_of_nonneg_left err (show 0 ≤ (u:ℝ)*cap by positivity)
  unfold shortfall
  rw [mul_sub, mul_add, ← div_div, mul_div_assoc', mul_div_cancel₀ _ mpos.ne',
    mul_div_cancel₀ _ mpos.ne']
  push_cast
  linarith only [dec, fail, Nat.cast_nonneg (α:=ℝ) q]

theorem bias_le_half (g : ProbComp Bool) (legal : probFailure g = 0) :
    advantage g legal ≤ 1/2 := by
  have hi : (probOutput g true).toReal ≤ 1 :=
    (ENNReal.toReal_mono ENNReal.one_ne_top probOutput_le_one).trans_eq ENNReal.toReal_one
  have lo : 0 ≤ (probOutput g true).toReal := ENNReal.toReal_nonneg
  rw [advantage, abs_le]
  constructor <;> linarith

private theorem balance {u cap q qD m s t : ℕ} (hm : 0 < m) (ht : t+1 ≤ m)
    {I w v d δ e : ℝ} (d0 : 0 ≤ d) (one : d ≤ δ)
    (h : 2 * I ≤ w + (q:ℝ)/m + (u:ℝ)*cap*d + replay u cap qD m s + δ + 1/(m:ℝ))
    (list : ((t+1:ℕ):ℝ) / m * (1-d) ≤ v)
    (cover : shortfall u cap q qD m s d ≤ (t:ℝ)/m + 2*e) :
    I ≤ 2 * (u:ℝ) * cap.choose 2 / ((m:ℝ)*s) + (q:ℝ)/m + (w+v)/2 + δ + e := by
  have mpos : 0 < (m:ℝ) := by exact_mod_cast hm
  have ratio : ((t+1:ℕ):ℝ) / m ≤ 1 :=
    (div_le_one mpos).mpr (by exact_mod_cast ht)
  have loss := (mul_le_of_le_one_left d0 ratio).trans one
  unfold shortfall at cover
  unfold replay at h
  simp only [Nat.cast_add, Nat.cast_one, div_eq_mul_inv] at cover h list loss ⊢
  linarith only [h, list, loss, cover]

variable {PK SK C M S R : Type} {u : ℕ} [NeZero u]
  [Fintype PK] [Fintype SK] [Fintype M] [Fintype S] [Fintype R]
  [DecidableEq PK] [DecidableEq C] [DecidableEq M] [DecidableEq S] [DecidableEq R]
  [Nonempty M] [Nonempty S] [Nonempty R] [SelectableType R]

/-- Either use a private coin to combine extraction and a bounded list
or use the list alone once it covers at least half the messages. -/
theorem with_list (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (cap q qD t : ℕ) (hc : 0 < cap) (dummy : M) (I e : ℝ) (hi : I ≤ 1/2) (he : 0 ≤ e)
    (B : Theorem7.Attack u PK M S C R)
    (hb : ∀ p, Within (STEventTrace.hashCost + pcoCost) (B p) q)
    (bound : 2 * I ≤ searchAdvantage (runROM (owPCA (Theorem7.st P) u cap B)) +
      (q:ℝ)/Fintype.card M + (u:ℝ)*cap*(STSecret.oneKeyFailure P total).toReal +
      replay u cap qD (Fintype.card M) (Fintype.card S) + delta P total u +
      1/(Fintype.card M:ℝ))
    (cover : (Fintype.card M - 1)/2 ≤ t ∨
      shortfall u cap q qD (Fintype.card M) (Fintype.card S) (STSecret.oneKeyFailure P total).toReal ≤
        (t:ℝ)/Fintype.card M + 2*e) :
    ∃ D : Theorem7.Attack u PK M S C R,
      (∀ p, Within (STEventTrace.hashCost + pcoCost) (D p) (max q t)) ∧
      I ≤ 2 * (u:ℝ) * cap.choose 2 / ((Fintype.card M:ℝ)*Fintype.card S) +
        (q:ℝ)/Fintype.card M + searchAdvantage (runROM (owPCA (Theorem7.st P) u cap D)) +
        delta P total u + e := by
  have pos : 0 < Fintype.card M := Fintype.card_pos
  have mpos : 0 < (Fintype.card M : ℝ) := by exact_mod_cast pos
  have one := delta_one_le P total u
  have d0 : 0 ≤ (STSecret.oneKeyFailure P total).toReal := ENNReal.toReal_nonneg
  by_cases large : (Fintype.card M - 1) / 2 ≤ t
  · let n := (Fintype.card M - 1) / 2 + 1
    obtain ⟨D, _, _, hd, list⟩ := guess_free (u:=u) (S:=S) P total cap n hc
      (by unfold n; omega) dummy
    refine ⟨D, fun p => (hd p).mono (by unfold n; omega), ?_⟩
    have ratio : 1/2 ≤ (n:ℝ)/Fintype.card M := by
      rw [div_le_div_iff₀ (by norm_num) mpos, one_mul]
      exact_mod_cast (show Fintype.card M ≤ n*2 by unfold n; omega)
    have enough := mul_le_mul_of_nonneg_right ratio (sub_nonneg.mpr (one.trans (delta_le_one P total u)))
    have hash : 0 ≤ (q:ℝ) / Fintype.card M := by positivity
    have pairs : 0 ≤ 2 * (u:ℝ) * cap.choose 2 / ((Fintype.card M:ℝ)*Fintype.card S) := by positivity
    linarith! only [enough, list, hi, he, one, d0, hash, pairs]
  · obtain ⟨D, _, _, hd, list⟩ := guess_free (u:=u) (S:=S) P total cap (t+1) hc (by omega) dummy
    refine ⟨mix B D, fun p => mix_budget B D _ (fun _ => rfl) p _
      ((hb p).mono (le_max_left _ _)) ((hd p).mono (by omega)), ?_⟩
    erw [mix_game P cap B D]
    exact balance pos (by omega : t+1 ≤ Fintype.card M) d0 one bound list (cover.resolve_left large)

end
end Frodo.Security.GHS.Theorem8

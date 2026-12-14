import SecurityProofs.Quantum.RewindSearch
import SecurityProofs.Quantum.RewindAmplify

/-! Transfer from two programmed circuits to an experiment on the common
reference. The two comparison experiments score the same monitor on the
correlated message tape and on a new, independent message tape. A sample
may discard bad tapes in either experiment. -/
namespace Frodo.Security.QuantumPuncture.Rewind
open private norm_run from SecurityProofs.Quantum.Puncture
open scoped Classical
open Finset
noncomputable section
variable {I J M T : Type} [Fintype I] [Fintype J] [Fintype M] [Nonempty M] [Fintype T]

/-- One setting of the outer randomness. The programmed circuits can
depend on hidden coins. The observable test uses only the probes, initial
state, accepting set, eligibility rule and supplied candidate messages. -/
structure Trial (I J M : Type) [Fintype I] where
  left : List (Layer I)
  right : List (Layer I)
  probes : List (Probe I J M)
  tape : J → M
  eligible : (J → M) → Bool
  E : Finset I
  x : State I
  unit : ‖x‖ = 1
  left_match : eligible tape → left.map referenceOnly = probes.map (Probe.layer tape)
  right_match : eligible tape → right.map referenceOnly = probes.map (Probe.layer tape)

namespace Trial
variable (a : Trial I J M)

def gap : ℝ :=
  if a.eligible a.tape then
    |QROM.acceptMass a.E (run true a.left a.x) -
     QROM.acceptMass a.E (run true a.right a.x)| / 2
  else 0

def hit (m : J → M) : ℝ :=
  find (monitorLayers (a.probes.map (Probe.layer m)) a.E) a.x

def test (g : ℝ → ℝ) (m : J → M) : ℝ := if a.eligible m then g (a.hit m) else 0

def dummy (g : ℝ → ℝ) : ℝ :=
  (∑ m : J → M, a.test g m) / Fintype.card (J → M)

omit [Fintype J] [Fintype M] [Nonempty M] in
private theorem valid (m : J → M) : 0 ≤ a.hit m ∧ a.hit m ≤ 1 := by
  unfold hit
  constructor
  · exact sum_nonneg fun _ _ => firstHit_nonneg ..
  · exact (le_add_of_nonneg_right (sq_nonneg _)).trans_eq
      ((mass_conservation _ _).trans (by rw [a.unit, one_pow]))

omit [Fintype J] [Fintype M] [Nonempty M] in
private theorem controlled {d : ℕ} (depth : a.probes.length ≤ d)
    (g : ℝ → ℝ) (C : ℝ)
    (low : ∀ p : ℝ, 0 ≤ p → p ≤ 1 → min (1/2) (d*p) ≤ C*g p) :
    a.gap ≤ C * a.test g a.tape := by
  unfold gap test
  split
  next ok =>
    have h := common_reference a.left a.right a.E a.x
      ((a.left_match ok).trans (a.right_match ok).symm)
    rw [a.left_match ok] at h
    have len : a.left.length = a.probes.length := by
      simpa using congrArg List.length (a.left_match ok)
    refine le_trans (le_min ?_ (h.trans (mul_le_mul_of_nonneg_right
      (Nat.cast_le.mpr (len.le.trans depth)) (a.valid _).1))) (low _ (a.valid _).1 (a.valid _).2)
    apply div_le_div_of_nonneg_right _ (by norm_num)
    have one (qs : List (Layer I)) := QROM.acceptMass_le_one a.E (run true qs a.x)
      ((norm_run ..).trans a.unit)
    exact abs_le.mpr ⟨by linarith [one a.right, QROM.acceptMass_nonneg a.E (run true a.left a.x)],
      by linarith [one a.left, QROM.acceptMass_nonneg a.E (run true a.right a.x)]⟩
  next => simp

theorem independent_test (g : ℝ → ℝ) (K : ℝ) (pos : 0 ≤ K)
    (high : ∀ p : ℝ, 0 ≤ p → p ≤ 1 → g p ≤ K*p) :
    a.dummy g ≤ K * (8 * (budget a.probes:ℝ) / Fintype.card M) := by
  apply le_trans _ (mul_le_mul_of_nonneg_left (independent a.probes a.E a.x a.unit) pos)
  unfold dummy
  rw [←mul_div_assoc, mul_sum]
  apply div_le_div_of_nonneg_right _ (Nat.cast_nonneg _)
  apply sum_le_sum
  intro m _
  unfold test
  split
  · exact high _ (a.valid m).1 (a.valid m).2
  · exact mul_nonneg pos (a.valid m).1

end Trial

/-- Averages over any finite outer law. In applications the weights sum
to one. Keeping nonnegative subdistributions also permits aborts. -/
def avg (w : T → ℝ) (f : T → ℝ) := ∑ t, w t * f t

def bias (w : T → ℝ) (a : T → Trial I J M) (g : ℝ → ℝ) :=
  |avg w (fun t => (a t).test g (a t).tape) - avg w (fun t => (a t).dummy g)| / 2

def guessCost (w : T → ℝ) (a : T → Trial I J M) :=
  avg w (fun t => 8 * (budget (a t).probes:ℝ) / Fintype.card M)

theorem transfer (w : T → ℝ) (nonneg : ∀ t, 0 ≤ w t) (a : T → Trial I J M)
    (d : ℕ) (depth : ∀ t, (a t).probes.length ≤ d)
    (g : ℝ → ℝ) (C K : ℝ) (hc : 0 ≤ C) (hk : 0 ≤ K)
    (low : ∀ p : ℝ, 0 ≤ p → p ≤ 1 → min (1/2) (d*p) ≤ C*g p)
    (high : ∀ p : ℝ, 0 ≤ p → p ≤ 1 → g p ≤ K*p) :
    avg w (fun t => (a t).gap) ≤ C * (2 * bias w a g + K * guessCost w a) := by
  have good : avg w (fun t => (a t).gap) ≤ C * avg w (fun t => (a t).test g (a t).tape) := by
    unfold avg
    rw [mul_sum]
    apply sum_le_sum
    intro t _
    rw [mul_left_comm]
    exact mul_le_mul_of_nonneg_left ((a t).controlled (depth t) g C low) (nonneg _)
  have dummy : avg w (fun t => (a t).dummy g) ≤ K * guessCost w a := by
    unfold guessCost avg
    rw [mul_sum]
    apply sum_le_sum
    intro t _
    rw [mul_left_comm]
    exact mul_le_mul_of_nonneg_left ((a t).independent_test g K hk high) (nonneg _)
  apply good.trans
  apply mul_le_mul_of_nonneg_left _ hc
  unfold bias
  linarith [le_abs_self (avg w (fun t => (a t).test g (a t).tape) - avg w (fun t => (a t).dummy g))]

theorem unamplified (w : T → ℝ) (nonneg : ∀ t, 0 ≤ w t) (a : T → Trial I J M)
    (d : ℕ) (depth : ∀ t, (a t).probes.length ≤ d) :
    avg w (fun t => (a t).gap) ≤ 2 * d * bias w a id + d * guessCost w a := by
  have h := transfer w nonneg a d depth id d 1 (Nat.cast_nonneg _) zero_le_one
    (fun p _ _ => min_le_right _ _) (fun p _ _ => by simp)
  linarith

theorem amplified (w : T → ℝ) (nonneg : ∀ t, 0 ≤ w t) (a : T → Trial I J M)
    (d L : ℕ) (depth : ∀ t, (a t).probes.length ≤ d)
    (hL : 1 ≤ L) (size : 2*d ≤ L^2) :
    avg w (fun t => (a t).gap) ≤ 4 * bias w a (RewindAmplify.success L) +
      2 * ((4*(L:ℝ)^2-1)/3) * guessCost w a := by
  have k : 2 * (d:ℝ) ≤ (L:ℝ)^2 := by exact_mod_cast size
  have amp := RewindAmplify.success_bounds L hL (2*d) k
  have low (p : ℝ) (hp : 0 ≤ p) (hp' : p ≤ 1) :
      min (1/2) (d*p) ≤ 2*RewindAmplify.success L p := by
    have h := (amp p hp hp').1
    rcases le_total 1 (2*(d:ℝ)*p) with e | e
    · rw [min_eq_left e] at h
      apply (min_le_left _ _).trans
      linarith
    · rw [min_eq_right e] at h
      apply (min_le_right _ _).trans
      linarith
  have K : 0 ≤ (4*(L:ℝ)^2-1)/3 := by
    have l : (1:ℝ) ≤ L := by exact_mod_cast hL
    nlinarith
  have h := transfer w nonneg a d depth (RewindAmplify.success L) 2 _ (by norm_num)
    K low (fun p h0 h1 => (amp p h0 h1).2)
  linarith

end
end Frodo.Security.QuantumPuncture.Rewind

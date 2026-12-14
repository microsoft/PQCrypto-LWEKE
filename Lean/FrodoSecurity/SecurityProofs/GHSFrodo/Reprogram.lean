import SecurityProofs.Quantum.Rewind
import Mathlib.Analysis.InnerProductSpace.PiL2
import Mathlib.Analysis.InnerProductSpace.LinearMap
import Mathlib.Algebra.Order.BigOperators.Ring.Finset
import Mathlib.Tactic.Linarith
import Mathlib.Tactic.Ring
import Mathlib.Tactic.Positivity

/-! # Reprogramming at hidden addresses

Work in a real inner product space (for a quantum workspace take the real
part of the complex inner product). For each round, the two gates agree
off a random set of addresses. On every *fixed* input the expected squared
norm in those addresses is at most p times the squared input norm. The
same hidden set index is used across all rounds.

The proof tracks the mean squared state difference and, separately, its
signed projections onto fixed unit vectors. This gives a quadratic-in-Q
bound in probability, rather than a square-root bound on trace distance. -/
namespace Frodo.Security.GHSFrodo.Reprogram
open Finset
open scoped InnerProductSpace
noncomputable section
variable {S E : Type} [Fintype S] [NormedAddCommGroup E] [InnerProductSpace ℝ E]

/-- A signed expectation over the hidden choice (not the expectation of
an absolute distinguishing advantage). -/
def avg (w f : S → ℝ) := ∑ s, w s * f s

private theorem avg_mono {w f g : S → ℝ} (hw : ∀ s, 0 ≤ w s) (h : ∀ s, f s ≤ g s) :
    avg w f ≤ avg w g :=
  sum_le_sum fun s _ => mul_le_mul_of_nonneg_left (h s) (hw s)

private theorem abs_avg {w f : S → ℝ} (hw : ∀ s, 0 ≤ w s) :
    |avg w f| ≤ avg w (fun s => |f s|) := by
  unfold avg
  apply (abs_sum_le_sum_abs ..).trans
  exact le_of_eq (sum_congr rfl fun s _ => by rw [abs_mul, abs_of_nonneg (hw s)])

private theorem cross {w f g : S → ℝ} {p t : ℝ} (hw : ∀ s, 0 ≤ w s)
    (hp : 0 ≤ p) (ht : 0 ≤ t)
    (hf : avg w (fun s => f s ^ 2) ≤ p)
    (hg : avg w (fun s => g s ^ 2) ≤ t ^ 2 * p) :
    avg w (fun s => f s * g s) ≤ t * p := by
  have cs : (avg w (fun s => f s * g s)) ^ 2 ≤
      avg w (fun s => f s ^ 2) * avg w (fun s => g s ^ 2) := by
    unfold avg
    apply sum_sq_le_sum_mul_sum_of_sq_le_mul
    · exact fun s _ => mul_nonneg (hw s) (sq_nonneg _)
    · exact fun s _ => mul_nonneg (hw s) (sq_nonneg _)
    · intro s _
      exact le_of_eq (by ring)
  have hgn : 0 ≤ avg w (fun s => g s ^ 2) :=
    sum_nonneg fun s _ => mul_nonneg (hw s) (sq_nonneg _)
  have bound : avg w (fun s => f s * g s) ^ 2 ≤ (t * p)^2 :=
    cs.trans ((mul_le_mul hf hg hgn hp).trans_eq (by ring))
  exact le_of_sq_le_sq bound (mul_nonneg ht hp)

abbrev Gate (E : Type) [NormedAddCommGroup E] [InnerProductSpace ℝ E] := E ≃ₗᵢ[ℝ] E

/-- A time-dependent pair of query circuits with shared randomness s.
The mask can include the public pre-query change of basis. Orthogonality
of the mask need not be postulated. -/
structure Queries (E S : Type) [NormedAddCommGroup E] [InnerProductSpace ℝ E]
    [Fintype S] (w : S → ℝ) (p : ℝ) where
  base : ℕ → Gate E
  alt : ℕ → S → Gate E
  mask : ℕ → S → E → E
  same : ∀ i s x, alt i s (x - mask i s x) = base i (x - mask i s x)
  sparse : ∀ i x, avg w (fun s => ‖mask i s x‖ ^ 2) ≤ p * ‖x‖ ^ 2

namespace Queries
variable {w : S → ℝ} {p : ℝ} (A : Queries E S w p)

private theorem step_dist (i : ℕ) (s : S) (x : E) :
    ‖A.alt i s x - A.base i x‖ ≤ 2 * ‖A.mask i s x‖ := by
  have h := A.same i s x
  rw [map_sub, map_sub] at h
  rw [show A.alt i s x - A.base i x = A.alt i s (A.mask i s x) -
      A.base i (A.mask i s x) by exact sub_eq_sub_iff_sub_eq_sub.mp h]
  exact (norm_sub_le ..).trans_eq (by rw [LinearIsometryEquiv.norm_map,
    LinearIsometryEquiv.norm_map, two_mul])

private theorem step_inner (i : ℕ) (s : S) (x y : E) :
    |⟪A.base i x, A.alt i s y - A.base i y⟫_ℝ| ≤
      ‖A.mask i s x‖ * ‖A.alt i s y - A.base i y‖ := by
  have h : ⟪A.base i (x - A.mask i s x), A.alt i s y - A.base i y⟫_ℝ = 0 := by
    rw [inner_sub_right, LinearIsometryEquiv.inner_map_map,
      ← A.same, LinearIsometryEquiv.inner_map_map, sub_self]
  rw [map_sub, inner_sub_left, sub_eq_zero] at h
  rw [h]
  exact (abs_real_inner_le_norm ..).trans_eq (by rw [LinearIsometryEquiv.norm_map])

/-- An invariant of the baseline and the family of reprogrammed states.
A fixed test vector is chosen independently of the hidden choice. -/
structure Close (w : S → ℝ) (p t : ℝ) (x : E) (y : S → E) : Prop where
  unit : ‖x‖ = 1
  sq : avg w (fun s => ‖y s - x‖ ^ 2) ≤ (2 * t)^2 * p
  proj : ∀ v : E, ‖v‖ ≤ 1 →
    |avg w (fun s => ⟪v, y s - x⟫_ℝ)| ≤ 2 * t^2 * p

private theorem at_unit (i : ℕ) {v : E} (hv : ‖v‖ ≤ 1) (hp : 0 ≤ p) :
    avg w (fun s => ‖A.mask i s v‖ ^ 2) ≤ p := by
  apply (A.sparse i v).trans
  simpa using mul_le_mul_of_nonneg_left (pow_le_pow_left₀ (norm_nonneg _) hv 2) hp

private theorem sq_step (i : ℕ) (hw : ∀ s, 0 ≤ w s) (hp : 0 ≤ p)
    {t : ℝ} (ht : 0 ≤ t) {x : E} {y : S → E} (H : Close w p t x y) :
    avg w (fun s => ‖A.alt i s (y s) - A.base i x‖ ^ 2) ≤ (2*(t+1))^2 * p := by
  have sp := A.at_unit i H.unit.le hp
  have cs := cross (f:=fun s => ‖A.mask i s x‖) (g:=fun s => ‖y s - x‖)
    hw hp (show 0 ≤ 2*t by positivity) sp H.sq
  calc
    _ ≤ avg w (fun s => ‖y s - x‖ ^ 2 + 4 * (‖A.mask i s x‖ * ‖y s - x‖) +
          4 * ‖A.mask i s x‖ ^ 2) := by
      apply avg_mono hw
      intro s
      have gap : ‖A.alt i s (y s) - A.base i x‖ ≤ ‖y s - x‖ + 2 * ‖A.mask i s x‖ := by
        apply (norm_sub_le_norm_sub_add_norm_sub _ (A.alt i s x) _).trans
        rw [← map_sub, LinearIsometryEquiv.norm_map]
        exact add_le_add le_rfl (A.step_dist i s x)
      exact (pow_le_pow_left₀ (norm_nonneg _) gap 2).trans_eq (by ring)
    _ = avg w (fun s => ‖y s - x‖ ^ 2) +
          4 * avg w (fun s => ‖A.mask i s x‖ * ‖y s - x‖) +
          4 * avg w (fun s => ‖A.mask i s x‖ ^ 2) := by
      unfold avg
      rw [mul_sum, mul_sum, ← sum_add_distrib, ← sum_add_distrib]
      apply sum_congr rfl
      intro s _
      ring
    _ ≤ _ := by linarith only [H.sq, cs, sp]

private theorem proj_step (i : ℕ) (hw : ∀ s, 0 ≤ w s) (hp : 0 ≤ p)
    {t : ℝ} (ht : 0 ≤ t) {x : E} {y : S → E} (H : Close w p t x y)
    (v : E) (hv : ‖v‖ ≤ 1) :
    |avg w (fun s => ⟪v, A.alt i s (y s) - A.base i x⟫_ℝ)| ≤ 2*(t+1)^2*p := by
  obtain ⟨a,rfl⟩ := (A.base i).surjective v
  rw [LinearIsometryEquiv.norm_map] at hv
  have sp := A.at_unit i hv hp
  have cs := cross (f:=fun s => ‖A.mask i s a‖) (g:=fun s => ‖y s - x‖)
    hw hp (show 0 ≤ 2*t by positivity) sp H.sq
  have cs' := cross (f:=fun s => ‖A.mask i s a‖) (g:=fun s => ‖A.mask i s x‖)
    hw hp zero_le_one sp (by simpa using A.at_unit i H.unit.le hp)
  let D := fun s => ⟪A.base i a, A.alt i s (y s) - A.base i (y s)⟫_ℝ
  have d : |avg w D| ≤ 2 * (2*t*p) + 2 * p := by
    calc
      _ ≤ avg w (fun s => |D s|) := abs_avg hw
      _ ≤ avg w (fun s => ‖A.mask i s a‖ * (2*‖y s - x‖ + 2*‖A.mask i s x‖)) := by
        apply avg_mono hw
        intro s
        apply (A.step_inner i s a (y s)).trans
        apply mul_le_mul_of_nonneg_left _ (norm_nonneg _)
        rw [show A.alt i s (y s) - A.base i (y s) =
          (A.alt i s (y s - x) - A.base i (y s - x)) + (A.alt i s x - A.base i x)
          by rw [map_sub, map_sub]; abel]
        apply (norm_add_le ..).trans
        apply add_le_add _ (A.step_dist i s x)
        exact (norm_sub_le ..).trans_eq (by rw [LinearIsometryEquiv.norm_map,
          LinearIsometryEquiv.norm_map, two_mul])
      _ = 2 * avg w (fun s => ‖A.mask i s a‖ * ‖y s - x‖) +
          2 * avg w (fun s => ‖A.mask i s a‖ * ‖A.mask i s x‖) := by
        unfold avg
        rw [mul_sum, mul_sum, ← sum_add_distrib]
        apply sum_congr rfl
        intro s _
        ring
      _ ≤ _ := by linarith only [cs,cs']
  have split : avg w (fun s => ⟪A.base i a, A.alt i s (y s) - A.base i x⟫_ℝ) =
      avg w D + avg w (fun s => ⟪a, y s - x⟫_ℝ) := by
    unfold avg
    rw [← sum_add_distrib]
    apply sum_congr rfl
    intro s _
    simp only [D, inner_sub_right, LinearIsometryEquiv.inner_map_map]
    ring
  rw [split]
  exact (abs_add_le ..).trans (by linarith only [d, H.proj a hv])

def run (U : ℕ → Gate E) (x : E) : ℕ → E
  | 0 => x
  | q+1 => U q (run U x q)

/-- Both estimates hold simultaneously at the end of the Q queries. -/
theorem close_run (hw : ∀ s, 0 ≤ w s) (hp : 0 ≤ p)
    (x : E) (hx : ‖x‖ = 1) (Q : ℕ) :
    Close w p Q (run A.base x Q) (fun s => run (fun i => A.alt i s) x Q) := by
  induction Q with
  | zero =>
    refine ⟨hx, ?_, ?_⟩
    · simp [run, avg]
    · intro v _
      simp [run, avg]
  | succ q ih =>
    rw [Nat.cast_succ]
    refine ⟨?_, A.sq_step q hw hp (Nat.cast_nonneg q) ih,
      A.proj_step q hw hp (Nat.cast_nonneg q) ih⟩
    rw [run, LinearIsometryEquiv.norm_map, ih.unit]

/-- For the observable M = 2·effect − identity this is the acceptance
probability on a unit input. -/
def score (M : E →ₗ[ℝ] E) (x : E) := (1 + ⟪x, M x⟫_ℝ) / 2

private theorem score_diff (M : E →ₗ[ℝ] E)
    (sym : ∀ x y, ⟪x, M y⟫_ℝ = ⟪M x, y⟫_ℝ) (x y : E) :
    score M y - score M x = ⟪M x, y - x⟫_ℝ +
      ⟪y - x, M (y - x)⟫_ℝ / 2 := by
  unfold score
  simp only [map_sub, inner_sub_right, inner_sub_left]
  rw [sym x y, real_inner_comm (M x) y, real_inner_comm (M x) x]
  ring

theorem Close.measure {t : ℝ} {x : E} {y : S → E} (H : Close w p t x y)
    (hw : ∀ s, 0 ≤ w s) (mass : ∑ s, w s = 1)
    (M : E →ₗ[ℝ] E) (sym : ∀ x y, ⟪x, M y⟫_ℝ = ⟪M x, y⟫_ℝ)
    (con : ∀ v, ‖M v‖ ≤ ‖v‖) :
    |avg w (fun s => score M (y s)) - score M x| ≤ 4*t^2*p := by
  let quad := fun s => ⟪y s - x, M (y s - x)⟫_ℝ
  have bound : |avg w quad| ≤ (2*t)^2 * p := by
    apply (abs_avg hw).trans
    apply le_trans _ H.sq
    apply avg_mono hw
    intro s
    exact (abs_real_inner_le_norm ..).trans ((mul_le_mul_of_nonneg_left
      (con _) (norm_nonneg _)).trans_eq (_root_.sq _).symm)
  have first := H.proj (M x) ((con x).trans_eq H.unit)
  have eq : avg w (fun s => score M (y s)) - score M x =
      avg w (fun s => ⟪M x, y s - x⟫_ℝ) + (avg w quad)/2 := by
    have h : score M x = ∑ s, w s * score M x := by rw [← sum_mul, mass, one_mul]
    unfold avg
    rw [h, ← sum_sub_distrib, Finset.sum_div, ← sum_add_distrib]
    apply sum_congr rfl
    intro s _
    simp only [quad, ← mul_sub, score_diff M sym]
    ring
  rw [eq]
  apply (abs_add_le ..).trans
  rw [abs_div, abs_of_pos (by norm_num : (0:ℝ) < 2)]
  linarith only [bound, first]

/-- Hidden-address reprogramming costs at most 4 Q² p in acceptance
probability. Q counts all accesses, including inverse and controlled
queries. This concerns the expectation over a single hidden draw s. -/
theorem reprogram (hw : ∀ s, 0 ≤ w s) (mass : ∑ s, w s = 1)
    (hp : 0 ≤ p) (x : E) (hx : ‖x‖ = 1) (Q : ℕ)
    (M : E →ₗ[ℝ] E) (sym : ∀ x y, ⟪x, M y⟫_ℝ = ⟪M x, y⟫_ℝ)
    (con : ∀ v, ‖M v‖ ≤ ‖v‖) :
    |avg w (fun s => score M (run (fun i => A.alt i s) x Q)) -
       score M (run A.base x Q)| ≤ 4*(Q:ℝ)^2*p :=
  (A.close_run hw hp x hx Q).measure hw mass M sym con

end Queries

open QuantumPuncture
open private phase_symm phase_expectation from SecurityProofs.Quantum.Rewind
variable {I : Type} [Fintype I]
open scoped Classical

def realGate (U : Unitary I) : Gate (State I) :=
  ⟨U.toLinearEquiv.restrictScalars ℝ, U.norm_map⟩

private theorem inner_re (x y : State I) :
    ⟪x, y⟫_ℝ = (⟪x, y⟫_ℂ).re := by
  rw [PiLp.inner_apply, PiLp.inner_apply, Complex.re_sum]
  rfl

private def observable (B : Finset I) : State I →ₗ[ℝ] State I :=
  -(realGate (Rewind.phase B)).toLinearEquiv.toLinearMap

private theorem symmetric (B : Finset I) (v z : State I) :
    ⟪v, observable B z⟫_ℝ = ⟪observable B v, z⟫_ℝ := by
  change ⟪v, -Rewind.phase B z⟫_ℝ = ⟪-Rewind.phase B v, z⟫_ℝ
  rw [inner_neg_left, inner_neg_right, inner_re, inner_re,
    LinearIsometryEquiv.inner_map_eq_flip, phase_symm]

private theorem contraction (B : Finset I) (v : State I) : ‖observable B v‖ ≤ ‖v‖ := by
  change ‖-Rewind.phase B v‖ ≤ ‖v‖
  rw [norm_neg, LinearIsometryEquiv.norm_map]

private theorem observable_score (B : Finset I) (v : State I) (hv : ‖v‖ = 1) :
    Queries.score (observable B) v = QROM.acceptMass B v := by
  change (1 + ⟪v, -Rewind.phase B v⟫_ℝ) / 2 = _
  rw [inner_neg_right, inner_re, phase_expectation, hv]
  ring

/-- A per-basis-state bound on the probability of falling in the hidden
set implies the expected projection norm bound, with no independence
requirement between different coordinates. -/
theorem sparse_of_marginal (w : S → ℝ) (p : ℝ) (marked : S → Finset I)
    (small : ∀ a, (∑ s, if a ∈ marked s then w s else 0) ≤ p) (x : State I) :
    avg w (fun s => ‖x - keep (marked s) x‖^2) ≤ p * ‖x‖^2 := by
  unfold avg
  simp_rw [removed_sq]
  calc
    _ = ∑ s, ∑ a : I, (if a ∈ marked s then w s else 0) * ‖x a‖^2 := by
      apply sum_congr rfl
      intro s _
      simp only [ite_mul, zero_mul, ← Finset.sum_filter, Finset.filter_mem_eq_inter,
        Finset.univ_inter, QROM.acceptMass, Finset.mul_sum]
    _ ≤ _ := by
      rw [Finset.sum_comm, PiLp.norm_sq_eq_of_L2 (fun _ : I => ℂ), Finset.mul_sum]
      apply sum_le_sum
      intro a _
      rw [← Finset.sum_mul]
      exact mul_le_mul_of_nonneg_right (small a) (sq_nonneg _)

/-- Execute Q complex gates. Each gate can incorporate the operations up to
the input of the next query. The preparation precedes the first gate. -/
def execute (U : ℕ → Unitary I) (x : State I) (Q : ℕ) :=
  Queries.run (fun i => realGate (U i)) x Q

theorem execute_norm (U : ℕ → Unitary I) (x : State I) (Q : ℕ) :
    ‖execute U x Q‖ = ‖x‖ := by
  unfold execute
  induction Q with
  | zero => rfl
  | succ _ ih => rw [Queries.run, LinearIsometryEquiv.norm_map, ih]

/-- Quantum hidden-set estimate in the same Born-rule semantics as the GHS
monitor. The gate families may differ arbitrarily on the marked subspace,
but must agree on all unmarked inputs. The marked set can vary by round. -/
theorem hidden_set (w : S → ℝ) (hw : ∀ s, 0 ≤ w s) (mass : ∑ s, w s = 1)
    (p : ℝ) (hp : 0 ≤ p) (base : ℕ → Unitary I) (alt : ℕ → S → Unitary I)
    (marked : ℕ → S → Finset I)
    (same : ∀ i s v, alt i s (keep (marked i s) v) = base i (keep (marked i s) v))
    (small : ∀ i a, (∑ s, if a ∈ marked i s then w s else 0) ≤ p)
    (x : State I) (hx : ‖x‖ = 1) (Q : ℕ) (B : Finset I) :
    |avg w (fun s => QROM.acceptMass B (execute (fun i => alt i s) x Q)) -
      QROM.acceptMass B (execute base x Q)| ≤ 4*(Q:ℝ)^2*p := by
  let A : Queries (State I) S w p := {
    base := fun i => realGate (base i)
    alt := fun i s => realGate (alt i s)
    mask := fun i s v => v - keep (marked i s) v
    same := by
      intro i s v
      rw [sub_sub_cancel]
      exact same i s v
    sparse := fun i => sparse_of_marginal w p (marked i) (small i)
  }
  have iden (U : ℕ → Unitary I) :
      QROM.acceptMass B (execute U x Q) = Queries.score (observable B) (execute U x Q) :=
    (observable_score B _ ((execute_norm _ _ _).trans hx)).symm
  simp_rw [iden]
  exact A.reprogram hw mass hp x hx Q (observable B) (symmetric B) (contraction B)

end
end Frodo.Security.GHSFrodo.Reprogram

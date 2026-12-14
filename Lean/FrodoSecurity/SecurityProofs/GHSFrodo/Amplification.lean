import SecurityProofs.GHSFrodo.Mixed
import Mathlib.Tactic.Choose

/-! # Exact second moment under randomized amplification

If a setup uses a queries and one monitor invocation uses b, the
schedule with j iterations makes a+(2j+1)b queries. The initial setup
is paid only once. The monitor and inverse monitor are charged equally.
-/
namespace Frodo.Security.GHSFrodo.Reprogram
open Finset
open scoped Classical
noncomputable section
variable {X V I : Type} {f : (X → V) → ℝ} {Q2 : ℝ}

/-- Flatten a mixture of mixtures. Different outer outcomes may use
different internal probability spaces and workspace dimensions. -/
theorem Mixed.combine [Fintype I] (r : I → ℝ) (q₂ : I → ℝ)
    (g : I → (X → V) → ℝ) (hr : ∀ i, 0 ≤ r i) (mass : ∑ i, r i = 1)
    (cost : (∑ i, r i * q₂ i) ≤ Q2) (each : ∀ i, Mixed (g i) (q₂ i))
    (eq : ∀ T, f T = ∑ i, r i * g i T) : Mixed f Q2 := by
  choose K inst s b h hs hmass hcost hreal heq using fun i => (each i).2
  let : ∀ i, Fintype (K i) := inst
  refine Mixed.of_weighted (I:=Σ i, K i) (fun j => r j.1 * s j.1 j.2)
    (fun j => b j.1 j.2) (fun j => h j.1 j.2) (fun j => mul_nonneg (hr j.1) (hs j.1 j.2))
    ?_ ?_ (fun j => hreal j.1 j.2) ?_
  · rw [Fintype.sum_sigma]
    simp_rw [← mul_sum, hmass, mul_one]
    exact mass
  · rw [Fintype.sum_sigma]
    apply le_trans _ cost
    apply sum_le_sum
    intro i _
    simp only [mul_assoc, ← mul_sum]
    exact mul_le_mul_of_nonneg_left (hcost i) (hr i)
  · intro T
    rw [eq, Fintype.sum_sigma]
    apply sum_congr rfl
    intro i _
    rw [heq, mul_sum]
    apply sum_congr rfl
    intro j _
    exact (mul_assoc ..).symm

/-- Expected square for a uniform number of iterations in 0,...,L−1. -/
def moment (L a b : ℕ) : ℝ :=
  (a:ℝ)^2 + 2*a*b*L + (b:ℝ)^2*((4*(L:ℝ)^2-1)/3)

private theorem sum_schedule (L a b : ℕ) :
    (∑ j ∈ range L, ((a:ℝ) + (2*(j:ℝ)+1)*b)^2) = moment L a b * L := by
  unfold moment
  induction L with
  | zero => simp
  | succ n ih => rw [sum_range_succ, Nat.cast_succ, ih]; ring

theorem moment_eq (L a b : ℕ) (pos : 0 < L) :
    (∑ j : Fin L, (((a + (2*j.val+1)*b : ℕ):ℝ)^2)) / L = moment L a b := by
  have nz : (L:ℝ) ≠ 0 := by exact_mod_cast pos.ne'
  push_cast
  rw [Fin.sum_univ_eq_sum_range (fun j => ((a:ℝ) + (2*(j:ℝ)+1)*b)^2), sum_schedule,
    mul_div_cancel_right₀ _ nz]

/-- The inner experiment can itself use any finite independent classical
randomness. Its per-j hypothesis is a bound on the second moment. -/
theorem Mixed.amplified (L a b : ℕ) (pos : 0 < L) (g : Fin L → (X → V) → ℝ)
    (each : ∀ j, Mixed (g j) (((a + (2*j.val+1)*b : ℕ):ℝ)^2))
    (eq : ∀ T, f T = (∑ j, g j T) / L) : Mixed f (moment L a b) := by
  have hp : (0:ℝ) < L := by exact_mod_cast pos
  refine Mixed.combine (fun _ : Fin L => (L:ℝ)⁻¹)
    (fun j => (((a + (2*j.val+1)*b : ℕ):ℝ)^2)) g (fun _ => by positivity) ?_ ?_ each ?_
  · simp [hp.ne']
  · rw [← mul_sum, ← div_eq_inv_mul, moment_eq L a b pos]
  · intro T
    rw [eq, ← mul_sum, div_eq_inv_mul]

end
end Frodo.Security.GHSFrodo.Reprogram

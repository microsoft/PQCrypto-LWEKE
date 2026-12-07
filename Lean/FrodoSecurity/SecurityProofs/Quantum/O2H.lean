import SecurityProofs.Quantum.HiddenSet
import SecurityProofs.Figure5.MixtureSecurity

/-! A finite classical setup can fix two correlated ordinary oracles, a marked
set, and a depth-bounded coherent circuit. The distinguishing advantage uses
the first-hit probability averaged over that same setup. -/
namespace Frodo.Security.QuantumPuncture
open Figure5MixtureSecurity QROM
noncomputable section
variable {T I : Type} [Fintype T] [Fintype I]

theorem mean_abs_diff (μ : PMF T) (a b : T → ℝ) :
    |mean μ a - mean μ b| ≤ mean μ (fun t => |a t - b t|) := by
  unfold mean
  rw [←Finset.sum_sub_distrib]
  simp_rw [←mul_sub]
  simpa only [abs_mul,abs_of_nonneg ENNReal.toReal_nonneg] using
    Finset.abs_sum_le_sum_abs (fun t => (μ t).toReal*(a t-b t)) Finset.univ

theorem find_nonneg (qs : List (Layer I)) (ψ : State I) : 0 ≤ find qs ψ :=
  Finset.sum_nonneg (fun j _ => firstHit_nonneg qs ψ j)

/-- The factor four is for twice the difference in acceptance probabilities;
the unnormalized probability difference has factor two. -/
theorem ensemble (μ : PMF T) (qs : T → List (Layer I)) (ψ : T → State I)
    (unit : ∀ t, ‖ψ t‖=1) (U : T → Unitary I) (E : T → Finset I) (depth : ℕ)
    (budget : ∀ t, (qs t).length ≤ depth) :
    2*|mean μ (fun t => acceptMass (E t) (U t (run false (qs t) (ψ t)))) -
        mean μ (fun t => acceptMass (E t) (U t (run true (qs t) (ψ t))))| ≤
      4*Real.sqrt ((depth:ℝ)*mean μ (fun t => find (qs t) (ψ t))) := by
  let a := fun t => acceptMass (E t) (U t (run false (qs t) (ψ t)))
  let b := fun t => acceptMass (E t) (U t (run true (qs t) (ψ t)))
  let f := fun t => find (qs t) (ψ t)
  have each (t : T) : |a t-b t| ≤ 2*Real.sqrt ((depth:ℝ)*f t) :=
    (acceptance (qs t) (ψ t) (unit t) (U t) (E t)).trans
      (mul_le_mul_of_nonneg_left (Real.sqrt_le_sqrt (mul_le_mul_of_nonneg_right
        (Nat.cast_le.mpr (budget t)) (find_nonneg ..))) (by norm_num))
  have tri := (mean_abs_diff μ a b).trans (mean_mono μ (fun t _ => each t))
  rw [mean_scale] at tri
  have root := mean_sqrt μ (fun t => (depth:ℝ)*f t)
    (fun t => mul_nonneg (Nat.cast_nonneg _) (find_nonneg ..))
  rw [mean_scale] at root
  change 2*|mean μ a - mean μ b| ≤ 4*Real.sqrt ((depth:ℝ)*mean μ f)
  linarith

end
end Frodo.Security.QuantumPuncture

namespace Frodo.Security.QuantumParallel
open QROM QuantumPuncture Figure5MixtureSecurity
open private run_eq from SecurityProofs.Quantum.Parallel
noncomputable section
variable {T X W : Type} [Fintype T] [Fintype X] [Fintype W] {lanes w : ℕ}

theorem find_reference (S : Finset X) (h h' : X → Word w) (agree : ∀ x ∉ S, h x = h' x)
    (qs : List (Step X W lanes w)) (ψ : Space X W lanes w) :
    find (qs.map (instrument S h h' agree)) ψ = find (referenceLayers S h qs) ψ := by
  induction qs generalizing ψ with
  | nil => rfl
  | cons q qs ih =>
    simp only [referenceLayers,List.map_cons,find_cons]
    exact congrArg (_ + ·) (ih (next (instrument S h h' agree q) ψ))

/-- Two coupled random tables queried coherently can be distinguished only
to the extent that the monitored reference experiment hits their disagreement
set. There is no independence assumption on the coupled classical setup. -/
theorem ensemble (μ : PMF T) (S : T → Finset X) (h h' : T → X → Word w)
    (agree : ∀ t x, x ∉ S t → h t x = h' t x)
    (qs : T → List (Step X W lanes w)) (ψ : T → Space X W lanes w) (unit : ∀ t, ‖ψ t‖=1)
    (U : T → Unitary (Basis X W lanes w)) (E : T → Finset (Basis X W lanes w))
    (depth : ℕ) (budget : ∀ t, (qs t).length ≤ depth) :
    2*|mean μ (fun t => acceptMass (E t) (U t (execute (h t) (qs t) (ψ t)))) -
        mean μ (fun t => acceptMass (E t) (U t (execute (h' t) (qs t) (ψ t))))| ≤
      4*Real.sqrt ((depth:ℝ)*mean μ (fun t => find (referenceLayers (S t) (h t) (qs t)) (ψ t))) := by
  simpa only [run_eq,List.length_map,Bool.false_eq_true,if_false,if_true,find_reference] using
    QuantumPuncture.ensemble μ (fun t => (qs t).map (instrument (S t) (h t) (h' t) (agree t))) ψ
      unit U E depth (by simpa using budget)

end
end Frodo.Security.QuantumParallel

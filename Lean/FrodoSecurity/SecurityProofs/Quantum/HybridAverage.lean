import SecurityProofs.Quantum.Hybrid

/-! Average the quantum single-address hybrid over a uniformly hidden
input. The real table, gates and input state are fixed before drawing
the address. The comparison table may vary with that address. -/
namespace Frodo.Security.QuantumHybrid
open QROM
noncomputable section

variable {X W : Type} [Fintype X] [Fintype W] {w : ℕ}

/-- Cauchy–Schwarz over the computational-basis input register. -/
theorem sum_sqrt_addressMass_le (ψ : Ket X W w) (unit : ‖ψ‖ = 1) :
    ∑ a, Real.sqrt (addressMass a ψ) ≤ Real.sqrt (Fintype.card X : ℝ) := by
  simpa [sum_addressMass, unit] using Real.sum_sqrt_mul_sqrt_le (s := Finset.univ)
    (f := fun _ : X => (1 : ℝ)) (g := fun a => addressMass a ψ) (fun _ => zero_le_one)
    (fun a => addressMass_nonneg a ψ)

/-- The same reference state is used for every choice of hidden address at
a fixed query layer. Each layer therefore costs at most √|X| in the sum. -/
theorem sum_exposure_le (h : X → Word w) (gates : List (Ket X W w ≃ₗᵢ[ℂ] Ket X W w))
    (ψ : Ket X W w) (unit : ‖ψ‖ = 1) :
    ∑ a, exposure h gates ψ a ≤ (gates.length : ℝ) * Real.sqrt (Fintype.card X : ℝ) := by
  induction gates generalizing ψ with
  | nil => simp [exposure]
  | cons U gs ih =>
    simp only [exposure, Finset.sum_add_distrib, List.length_cons, Nat.cast_add, Nat.cast_one,
      add_mul, one_mul]
    have h₁ := sum_sqrt_addressMass_le (U ψ) (by simpa using unit)
    have h₂ := ih (query h (U ψ)) (by simpa using unit)
    linarith

/-- Uniformly hide one input and change its response arbitrarily. The average
Euclidean distance of the final states is bounded by 2q/√|X|, where q is the
number of coherent calls to the reference table. -/
theorem mean_run_diff_le [Nonempty X] (h : X → Word w) (changed : X → X → Word w)
    (agree : ∀ a x, x ≠ a → h x = changed a x) (gates : List (Ket X W w ≃ₗᵢ[ℂ] Ket X W w))
    (ψ : Ket X W w) (unit : ‖ψ‖ = 1) :
    (∑ a, ‖run h gates ψ - run (changed a) gates ψ‖) / (Fintype.card X : ℝ) ≤
      2 * (gates.length : ℝ) / Real.sqrt (Fintype.card X : ℝ) := by
  have card_pos : (0 : ℝ) < Fintype.card X := by exact_mod_cast Fintype.card_pos
  have dist : ∑ a, ‖run h gates ψ - run (changed a) gates ψ‖ ≤
      2 * (gates.length : ℝ) * Real.sqrt (Fintype.card X : ℝ) := by
    calc
      _ ≤ ∑ a, 2 * exposure h gates ψ a := Finset.sum_le_sum (fun a _ =>
        run_diff_le a h (changed a) (agree a) gates ψ)
      _ = 2 * ∑ a, exposure h gates ψ a := (Finset.mul_sum _ _ _).symm
      _ ≤ 2 * (gates.length : ℝ) * Real.sqrt (Fintype.card X : ℝ) := by
        linarith [sum_exposure_le h gates ψ unit]
  apply (div_le_div_iff₀ card_pos (Real.sqrt_pos.2 card_pos)).2
  calc
    _ ≤ (2 * (gates.length : ℝ) * Real.sqrt (Fintype.card X : ℝ)) *
        Real.sqrt (Fintype.card X : ℝ) :=
      mul_le_mul_of_nonneg_right dist (Real.sqrt_nonneg _)
    _ = _ := by rw [mul_assoc, Real.mul_self_sqrt card_pos.le]

private theorem sum_norm_mul_norm_le {I : Type} [Fintype I] (u v : EuclideanSpace ℂ I) :
    ∑ i, ‖u i‖ * ‖v i‖ ≤ ‖u‖ * ‖v‖ := by
  have h := Real.sum_mul_le_sqrt_mul_sqrt Finset.univ (fun i => ‖u i‖) (fun i => ‖v i‖)
  simpa only [← PiLp.norm_sq_eq_of_L2 (fun _ : I => ℂ) u,
    ← PiLp.norm_sq_eq_of_L2 (fun _ : I => ℂ) v, Real.sqrt_sq (norm_nonneg _)] using h

/-- A binary computational-basis measurement on normalized pure states
changes acceptance by at most their Euclidean distance. -/
theorem acceptMass_diff_le {I : Type} [Fintype I] (E : Finset I) (u v : EuclideanSpace ℂ I)
    (hu : ‖u‖ = 1) (hv : ‖v‖ = 1) :
    |acceptMass E u - acceptMass E v| ≤ ‖u-v‖ := by
  classical
  let d := fun i : I => ‖u i‖ ^ 2 - ‖v i‖ ^ 2
  have hzero : ∑ i, d i = 0 := by
    simp only [d, Finset.sum_sub_distrib, ← PiLp.norm_sq_eq_of_L2 (fun _ : I => ℂ) u,
      ← PiLp.norm_sq_eq_of_L2 (fun _ : I => ℂ) v, hu, hv, sub_self]
  have hc : ∑ i ∈ Eᶜ, d i = - ∑ i ∈ E, d i := by
    linarith [E.sum_add_sum_compl d]
  have half : 2 * |∑ i ∈ E, d i| ≤ ∑ i, |d i| := by
    have a := Finset.abs_sum_le_sum_abs d E
    have b := Finset.abs_sum_le_sum_abs d Eᶜ
    rw [hc, abs_neg] at b
    linarith [E.sum_add_sum_compl (fun i => |d i|)]
  have each (i : I) : |d i| ≤ ‖(u-v) i‖ * (‖u i‖ + ‖v i‖) := by
    rw [show d i = (‖u i‖ - ‖v i‖) * (‖u i‖ + ‖v i‖) by dsimp [d]; ring, abs_mul,
      abs_of_nonneg (add_nonneg (norm_nonneg _) (norm_nonneg _))]
    exact mul_le_mul_of_nonneg_right (abs_norm_sub_norm_le (u i) (v i))
      (add_nonneg (norm_nonneg _) (norm_nonneg _))
  have hsum : ∑ i, |d i| ≤ 2 * ‖u-v‖ := calc
    _ ≤ ∑ i, ‖(u-v) i‖ * (‖u i‖ + ‖v i‖) := Finset.sum_le_sum (fun i _ => each i)
    _ = (∑ i, ‖(u-v) i‖ * ‖u i‖) + ∑ i, ‖(u-v) i‖ * ‖v i‖ := by simp only [mul_add, Finset.sum_add_distrib]
    _ ≤ ‖u-v‖ * ‖u‖ + ‖u-v‖ * ‖v‖ :=
      add_le_add (sum_norm_mul_norm_le (u-v) u) (sum_norm_mul_norm_le (u-v) v)
    _ = _ := by rw [hu, hv]; ring
  have hd : acceptMass E u - acceptMass E v = ∑ i ∈ E, d i :=
    (Finset.sum_sub_distrib (f := fun i => ‖u i‖ ^ 2) (g := fun i => ‖v i‖ ^ 2)).symm
  rw [hd]
  linarith

/-- The average absolute change in a final measurement's acceptance probability
obeys the same bound, including after a table-independent final unitary. -/
theorem mean_accept_diff_le [Nonempty X] (h : X → Word w) (changed : X → X → Word w)
    (agree : ∀ a x, x ≠ a → h x = changed a x) (gates : List (Ket X W w ≃ₗᵢ[ℂ] Ket X W w))
    (U : Ket X W w ≃ₗᵢ[ℂ] Ket X W w) (E : Finset (Basis X W w)) (ψ : Ket X W w)
    (unit : ‖ψ‖ = 1) :
    (∑ a, |acceptMass E (U (run h gates ψ)) - acceptMass E (U (run (changed a) gates ψ))|) /
      (Fintype.card X : ℝ) ≤ 2 * (gates.length : ℝ) / Real.sqrt (Fintype.card X : ℝ) := by
  apply le_trans _ (mean_run_diff_le h changed agree gates ψ unit)
  apply div_le_div_of_nonneg_right _ (Nat.cast_nonneg _)
  apply Finset.sum_le_sum
  intro a _
  have h₁ : ‖U (run h gates ψ)‖ = 1 := by simp [run_norm,unit]
  have h₂ : ‖U (run (changed a) gates ψ)‖ = 1 := by simp [run_norm,unit]
  simpa only [← map_sub, LinearIsometryEquiv.norm_map] using
    acceptMass_diff_le E (U (run h gates ψ)) (U (run (changed a) gates ψ)) h₁ h₂

private def mean {A : Type} [Fintype A] (p : A → ℝ) : ℝ := (∑ a, p a) / Fintype.card A

private theorem mean_const {A : Type} [Fintype A] [Nonempty A] (c : ℝ) :
    mean (fun _ : A => c) = c := by
  have hc : (Fintype.card A : ℝ) ≠ 0 := by exact_mod_cast Fintype.card_ne_zero
  simp [mean, nsmul_eq_mul, mul_div_cancel_left₀ _ hc]

private theorem mean_abs_diff {A : Type} [Fintype A] (p q : A → ℝ) :
    |mean p - mean q| ≤ mean (fun a => |p a - q a|) := by
  unfold mean
  rw [← sub_div, abs_div, abs_of_nonneg (show 0 ≤ (Fintype.card A : ℝ) from Nat.cast_nonneg _),
    ← Finset.sum_sub_distrib]
  exact div_le_div_of_nonneg_right (Finset.abs_sum_le_sum_abs _ _) (Nat.cast_nonneg _)

/-- Sample a uniform table and an independently uniform hidden input, then
run a circuit on the table with the specified value changed at that input. -/
def changedAccept (changed : (X → Word w) → X → X → Word w)
    (gates : List (Ket X W w ≃ₗᵢ[ℂ] Ket X W w)) (U : Ket X W w ≃ₗᵢ[ℂ] Ket X W w)
    (E : Finset (Basis X W w)) (ψ : Ket X W w) : ℝ := by
  classical
  exact mean (fun h => mean (fun a => acceptMass E (U (run (changed h a) gates ψ))))

/-- Operational probability bound including the original random-oracle table
draw and the hidden address draw. The replacement may depend on the table. -/
theorem qromAccept_reprogram_le [Nonempty X] (changed : (X → Word w) → X → X → Word w)
    (agree : ∀ h a x, x ≠ a → h x = changed h a x)
    (gates : List (Ket X W w ≃ₗᵢ[ℂ] Ket X W w)) (U : Ket X W w ≃ₗᵢ[ℂ] Ket X W w)
    (E : Finset (Basis X W w)) (ψ : Ket X W w) (unit : ‖ψ‖ = 1) :
    |qromAccept gates U E ψ - changedAccept changed gates U E ψ| ≤
      2 * (gates.length : ℝ) / Real.sqrt (Fintype.card X : ℝ) := by
  classical
  let p := fun h : X → Word w => acceptMass E (U (run h gates ψ))
  let q := fun (h : X → Word w) (a : X) => acceptMass E (U (run (changed h a) gates ψ))
  let b := 2 * (gates.length : ℝ) / Real.sqrt (Fintype.card X : ℝ)
  have per (h : X → Word w) : |p h - mean (q h)| ≤ b := calc
    _ = |mean (fun _ : X => p h) - mean (q h)| := by rw [mean_const]
    _ ≤ mean (fun a => |p h - q h a|) := mean_abs_diff _ _
    _ ≤ _ := mean_accept_diff_le h (changed h) (agree h) gates U E ψ unit
  change |mean p - mean (fun h => mean (q h))| ≤ b
  calc
    _ ≤ mean (fun h => |p h - mean (q h)|) := mean_abs_diff _ _
    _ ≤ mean (fun _ : X → Word w => b) := div_le_div_of_nonneg_right
      (Finset.sum_le_sum (fun h _ => per h)) (Nat.cast_nonneg _)
    _ = _ := mean_const b

end
end Frodo.Security.QuantumHybrid

import SecurityProofs.GHSFrodo.Mask

/-! # Mixtures of coherent expansion tests

Random choices made independently of the oracle may select different
circuits, workspace dimensions, and query counts. The reprogramming
price uses the second moment of the count, which need not be its
worst-case square. The mixture law is common to both experiments.
-/
namespace Frodo.Security.GHSFrodo.Reprogram
open Finset
open scoped Classical
noncomputable section

variable {X V S J I : Type} {f : (X → V) → ℝ} {Q2 : ℝ}

/-- An independent finite mixture of pure query algorithms with expected
squared query count at most Q2. The second moment includes all accesses
to the expansion table, including those made on reversed passes. -/
def Mixed (f : (X → V) → ℝ) (Q2 : ℝ) : Prop :=
  0 ≤ Q2 ∧ ∃ (I : Type) (_ : Fintype I) (r : I → ℝ) (q : I → ℕ)
    (g : I → (X → V) → ℝ),
    (∀ i, 0 ≤ r i) ∧ (∑ i, r i = 1) ∧ (∑ i, r i * (q i : ℝ)^2) ≤ Q2 ∧
    (∀ i, Realized (g i) (q i)) ∧ (∀ T, f T = ∑ i, r i * g i T)

/-- The nonnegative moment follows from the mixture weights. -/
theorem Mixed.of_weighted [Fintype I] (r : I → ℝ) (q : I → ℕ)
    (g : I → (X → V) → ℝ) (hr : ∀ i, 0 ≤ r i) (mass : ∑ i, r i = 1)
    (cost : (∑ i, r i * (q i : ℝ)^2) ≤ Q2) (each : ∀ i, Realized (g i) (q i))
    (eq : ∀ T, f T = ∑ i, r i * g i T) : Mixed f Q2 :=
  ⟨(sum_nonneg fun i _ => mul_nonneg (hr i) (sq_nonneg _)).trans cost,
    I, inferInstance, r, q, g, hr, mass, cost, each, eq⟩

theorem Realized.mixed {Q : ℕ} (hf : Realized f Q) : Mixed f ((Q:ℝ)^2) :=
  Mixed.of_weighted (fun _ : Unit => 1) (fun _ => Q) (fun _ => f)
    (fun _ => zero_le_one) (by simp) (by simp) (fun _ => hf) (by simp)

theorem Mixed.mono (hf : Mixed f Q2) {R : ℝ} (h : Q2 ≤ R) : Mixed f R := by
  obtain ⟨_,I,inst,r,q,g,hr,mass,cost,each,eq⟩ := hf
  exact Mixed.of_weighted r q g hr mass (cost.trans h) each eq

theorem Mixed.bounded (hf : Mixed f Q2) (T : X → V) : 0 ≤ f T ∧ f T ≤ 1 := by
  obtain ⟨_,I,inst,r,q,g,hr,mass,_,each,eq⟩ := hf
  rw [eq]
  refine ⟨sum_nonneg fun i _ => mul_nonneg (hr i) ((each i).bounded T).1, ?_⟩
  refine le_trans (sum_le_sum ?_) mass.le
  exact fun i _ => mul_le_of_le_one_right (hr i) ((each i).bounded T).2

/-- Planted-table bound for a classically randomized quantum test. -/
theorem Mixed.planted [Fintype S] (hf : Mixed f Q2)
    (w : S → ℝ) (hw : ∀ s, 0 ≤ w s) (mass : ∑ s, w s = 1)
    (p : ℝ) (hp : 0 ≤ p) (a : S → J → X)
    (hhit : ∀ x, (∑ s, w s * (if x ∈ Set.range (a s) then (1:ℝ) else 0)) ≤ p)
    (T : X → V) (v : J → V) :
    |(∑ s, w s * f (Plant.put (a s) T v)) - f T| ≤ 4*Q2*p := by
  obtain ⟨_,I,inst,r,q,g,hr,_,cost,each,eq⟩ := hf
  let F := fun s => Plant.put (a s) T v
  have swap : (∑ s, w s * f (F s)) = ∑ i, r i * ∑ s, w s * g i (F s) := by
    simp_rw [eq, mul_sum]
    rw [sum_comm]
    exact sum_congr rfl fun i _ => sum_congr rfl fun s _ => mul_left_comm ..
  rw [swap, eq, ← sum_sub_distrib]
  apply (abs_sum_le_sum_abs ..).trans
  calc
    _ ≤ ∑ i, 4 * (r i * (q i : ℝ)^2) * p := by
      apply sum_le_sum
      intro i _
      rw [← mul_sub, abs_mul, abs_of_nonneg (hr i)]
      exact (mul_le_mul_of_nonneg_left ((each i).planted w hw mass p hp a hhit T v)
        (hr i)).trans_eq (by ring)
    _ ≤ _ := by
      rw [← sum_mul, ← mul_sum]
      exact mul_le_mul_of_nonneg_right (mul_le_mul_of_nonneg_left cost (by norm_num)) hp

end
end Frodo.Security.GHSFrodo.Reprogram

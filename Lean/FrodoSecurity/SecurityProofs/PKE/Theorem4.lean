import SecurityProofs.PKE.NormalFormGame
import SecurityProofs.PKE.PivotSelection
import Mathlib.Tactic.FieldSimp

/-! The quantitative distributional reduction in Theorem 4.
The proof counts the probability of obtaining an invertible minor, carries
the selected noise through the reduction, and charges the exceptional event.
The extensional selector below chooses a certified basis of rows. The proof
does not attach a gate count or run time to basis computation. -/
namespace Frodo.Security.NormalGame
open Matrix NormalForm
noncomputable section

def certifiedPivot {d n k : ℕ} (Y : Mtx (RingQ d) (n+k) n)
    (h : Y ∉ badPrefix d n k) : Pivot Y := by
  classical
  have good : Y.map (parity d) ∉ badDesigns n (n+k) := by
    simpa [badPrefix] using h
  let pick := (exists_pivot_of_good Y good).choose
  let P := Y.submatrix pick id
  have hu : IsUnit P := (exists_pivot_of_good Y good).choose_spec
  have hd := (P.isUnit_iff_isUnit_det).mp hu
  exact ⟨pick, P⁻¹, P.nonsing_inv_mul hd, P.mul_nonsing_inv hd⟩

def selectPivot (d n k : ℕ) : Selector (RingQ d) n (n+k) := fun Y => by
  classical
  exact if h : Y ∈ badPrefix d n k then none else some (certifiedPivot Y h)

theorem select_abort (d n k : ℕ) : abort (selectPivot d n k) ≤ 1 / (2:ℝ)^k := by
  classical
  have eqbad : bad (selectPivot d n k) = badPrefix d n k := by
    ext Y
    by_cases h : Y ∈ badPrefix d n k <;> simp [bad, selectPivot, h]
  unfold abort
  rw [eqbad]
  have pop : (0:ℝ) < Fintype.card (Mtx (RingQ d) (n+k) n) := by
    exact_mod_cast Fintype.card_pos
  apply (div_le_div_iff₀ pop (pow_pos (by norm_num) k)).mpr
  rw [one_mul]
  exact_mod_cast prefix_failure_count d n k

/-- For every lossless classical test and each coefficient law χ, the
reduction uses n+k prefix rows and m further rows sharing one uniform secret.
The absolute distinguishing gap drops by at most 2⁻ᵏ. -/
theorem theorem4 {m n : ℕ} (d k : ℕ) (χ : PMF (RingQ d))
    (test : Mtx (RingQ d) m n × Col (RingQ d) m → PMF Bool) :
    let B := reduce (selectPivot d n k) test
    |Hybrid.win (normalReal χ test) - Hybrid.win (normalIdeal test)| ≤
      |Hybrid.win (sourceReal χ B) - Hybrid.win (sourceIdeal B)| + 1 / (2:ℝ)^k :=
  (reduction_bound χ (selectPivot d n k) test).trans
    (add_le_add le_rfl (select_abort d n k))

end
end Frodo.Security.NormalGame

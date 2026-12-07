import SecurityProofs.Quantum.HybridAverage

/-! Relate a fixed-address hybrid to a quantum experiment that chooses a query
uniformly, runs the reference circuit up to its input, and measures the address
register. No independence of the changed address from the reference table is
needed for this pointwise result. -/
namespace Frodo.Security.QuantumHybrid
open QROM
noncomputable section

variable {X W : Type} [Fintype X] [Fintype W] {w : ℕ}

/-- State just before query j. All preceding queries use the reference table. -/
def beforeQuery (h : X → Word w) :
    (gates : List (Ket X W w ≃ₗᵢ[ℂ] Ket X W w)) → Ket X W w → Fin gates.length → Ket X W w
  | [], _, j => Fin.elim0 j
  | U :: us, ψ, j => Fin.cases (U ψ) (beforeQuery h us (query h (U ψ))) j

theorem beforeQuery_norm (h : X → Word w) (gates : List (Ket X W w ≃ₗᵢ[ℂ] Ket X W w))
    (ψ : Ket X W w) (j : Fin gates.length) : ‖beforeQuery h gates ψ j‖ = ‖ψ‖ := by
  induction gates generalizing ψ with
  | nil => exact Fin.elim0 j
  | cons U us ih =>
    refine Fin.cases ?_ (fun i => ?_) j
    · exact U.norm_map _
    · simpa only [beforeQuery, Fin.cases_succ, LinearIsometryEquiv.norm_map] using
        ih (query h (U ψ)) i

theorem exposure_sum (a : X) (h : X → Word w) (gates : List (Ket X W w ≃ₗᵢ[ℂ] Ket X W w))
    (ψ : Ket X W w) :
    exposure h gates ψ a = ∑ j, Real.sqrt (addressMass a (beforeQuery h gates ψ j)) := by
  induction gates generalizing ψ with
  | nil => simp [exposure]
  | cons U us ih =>
    change _ = ∑ j : Fin (us.length + 1), Real.sqrt (addressMass a (beforeQuery h (U :: us) ψ j))
    rw [Fin.sum_univ_succ]
    simp [exposure, beforeQuery, ih]

/-- Born-rule measurement of the address register, retaining no other output. -/
def addressLaw (ψ : Ket X W w) (unit : ‖ψ‖ = 1) : PMF X :=
  PMF.ofFintype (fun a => ENNReal.ofReal (addressMass a ψ)) (by
    rw [← ENNReal.ofReal_sum_of_nonneg (fun a _ => addressMass_nonneg a ψ), sum_addressMass, unit]
    norm_num)

def findLaw (h : X → Word w) (gates : List (Ket X W w ≃ₗᵢ[ℂ] Ket X W w)) (positive : 0 < gates.length)
    (ψ : Ket X W w) (unit : ‖ψ‖ = 1) : PMF X := by
  haveI : Nonempty (Fin gates.length) := ⟨⟨0, positive⟩⟩
  exact (PMF.uniformOfFintype (Fin gates.length)).bind fun j =>
    addressLaw (beforeQuery h gates ψ j) ((beforeQuery_norm h gates ψ j).trans unit)

theorem findLaw_apply (a : X) (h : X → Word w) (gates : List (Ket X W w ≃ₗᵢ[ℂ] Ket X W w))
    (positive : 0 < gates.length) (ψ : Ket X W w) (unit : ‖ψ‖ = 1) :
    (findLaw h gates positive ψ unit a).toReal =
      (∑ j, addressMass a (beforeQuery h gates ψ j)) / (gates.length : ℝ) := by
  classical
  simp only [findLaw, PMF.bind_apply, tsum_fintype, PMF.uniformOfFintype_apply,
    Fintype.card_fin, addressLaw, PMF.ofFintype_apply, ← Finset.mul_sum, ENNReal.toReal_mul,
    ENNReal.toReal_inv, ENNReal.toReal_natCast]
  rw [← ENNReal.ofReal_sum_of_nonneg (fun j _ => addressMass_nonneg a _)]
  rw [ENNReal.toReal_ofReal (Finset.sum_nonneg fun _ _ => addressMass_nonneg a _), div_eq_inv_mul]

/-- The reference and changed circuits differ by at most twice the query
count times the square root of the success probability of the explicit
uniform-stopping address measurement. -/
theorem run_diff_le_find (a : X) (h h' : X → Word w) (agree : ∀ x, x ≠ a → h x = h' x)
    (gates : List (Ket X W w ≃ₗᵢ[ℂ] Ket X W w)) (positive : 0 < gates.length)
    (ψ : Ket X W w) (unit : ‖ψ‖ = 1) :
    ‖run h gates ψ - run h' gates ψ‖ ≤ 2 * gates.length * Real.sqrt (findLaw h gates positive ψ unit a).toReal := by
  have qpos : (0 : ℝ) < gates.length := by exact_mod_cast positive
  have m := findLaw_apply a h gates positive ψ unit
  have hm := (eq_div_iff qpos.ne').mp m
  have hs := Real.sum_sqrt_mul_sqrt_le (s := Finset.univ)
    (f := fun _ : Fin gates.length => (1 : ℝ)) (g := fun j => addressMass a (beforeQuery h gates ψ j))
    (fun _ => zero_le_one) (fun j => addressMass_nonneg a _)
  simp only [Real.sqrt_one, one_mul, Finset.sum_const, Finset.card_univ, Fintype.card_fin,
    nsmul_eq_mul, mul_one] at hs
  rw [← hm, mul_comm _ (gates.length : ℝ), Real.sqrt_mul qpos.le, ← mul_assoc,
    Real.mul_self_sqrt qpos.le] at hs
  rw [← exposure_sum] at hs
  linarith [run_diff_le a h h' agree gates ψ]

/-- Observable distinguishing advantage for an arbitrary final unitary and
accepting measurement event in the same two fixed-table experiments. -/
theorem accept_diff_le_find (a : X) (h h' : X → Word w) (agree : ∀ x, x ≠ a → h x = h' x)
    (gates : List (Ket X W w ≃ₗᵢ[ℂ] Ket X W w)) (positive : 0 < gates.length)
    (U : Ket X W w ≃ₗᵢ[ℂ] Ket X W w) (E : Finset (Basis X W w)) (ψ : Ket X W w) (unit : ‖ψ‖ = 1) :
    |acceptMass E (U (run h gates ψ)) - acceptMass E (U (run h' gates ψ))| ≤
      2 * gates.length * Real.sqrt (findLaw h gates positive ψ unit a).toReal := by
  apply le_trans _ (run_diff_le_find a h h' agree gates positive ψ unit)
  have hu : ‖U (run h gates ψ)‖ = 1 := by simp [run_norm, unit]
  have hv : ‖U (run h' gates ψ)‖ = 1 := by simp [run_norm, unit]
  simpa only [← map_sub, LinearIsometryEquiv.norm_map] using acceptMass_diff_le E _ _ hu hv

end
end Frodo.Security.QuantumHybrid

import SecurityProofs.Quantum.Qrom

/-! Reprogramming one input of a quantum random oracle. All query magnitudes
are evaluated in the reference execution, including when prior queries
have entangled the address with the answer and work registers. -/
namespace Frodo.Security.QuantumHybrid
open QROM
noncomputable section

variable {X W : Type} [Fintype X] [Fintype W] {w : ℕ}

def addressMass (a : X) (ψ : Ket X W w) : ℝ :=
  ∑ p : Word w × W, ‖ψ (a,p)‖ ^ 2

theorem addressMass_nonneg (a : X) (ψ : Ket X W w) : 0 ≤ addressMass a ψ :=
  Finset.sum_nonneg (fun _ _ => sq_nonneg _)

theorem sum_addressMass (ψ : Ket X W w) : ∑ a, addressMass a ψ = ‖ψ‖ ^ 2 := by
  rw [PiLp.norm_sq_eq_of_L2 (fun _ : Basis X W w => ℂ) ψ]
  exact (Fintype.sum_prod_type (fun p : Basis X W w => ‖ψ p‖ ^ 2)).symm

/-- Orthogonal projection on the computational subspace with address a. -/
def project (a : X) (ψ : Ket X W w) : Ket X W w := by
  classical
  exact (WithLp.equiv 2 (Basis X W w → ℂ)).symm (fun p => if p.1 = a then ψ p else 0)

theorem project_norm (a : X) (ψ : Ket X W w) : ‖project a ψ‖ = Real.sqrt (addressMass a ψ) := by
  classical
  have h : ‖project a ψ‖ ^ 2 = addressMass a ψ := by
    rw [PiLp.norm_sq_eq_of_L2 (fun _ : Basis X W w => ℂ) _, Fintype.sum_prod_type]
    simp [addressMass, project, apply_ite, Finset.sum_ite_irrel]
  rw [← h, Real.sqrt_sq (norm_nonneg _)]

private theorem same_difference (a : X) (h h' : X → Word w) (agree : ∀ x, x ≠ a → h x = h' x)
    (ψ : Ket X W w) :
    query h ψ - query h' ψ = query h (project a ψ) - query h' (project a ψ) := by
  classical
  ext ⟨x,y,t⟩
  change ψ (x, wordXor y (h x), t) - ψ (x, wordXor y (h' x), t) =
    (if x = a then ψ (x, wordXor y (h x), t) else 0) -
    (if x = a then ψ (x, wordXor y (h' x), t) else 0)
  by_cases hx : x = a
  · simp [hx]
  · rw [agree x hx]
    simp [hx]

/-- The two oracle unitaries act identically on the orthogonal complement
of the reprogrammed address. On its subspace the norm difference is ≤ 2. -/
theorem query_diff_le (a : X) (h h' : X → Word w) (agree : ∀ x, x ≠ a → h x = h' x)
    (ψ : Ket X W w) :
    ‖query h ψ - query h' ψ‖ ≤ 2 * Real.sqrt (addressMass a ψ) := by
  rw [same_difference a h h' agree ψ, ← project_norm, two_mul]
  simpa only [LinearIsometryEquiv.norm_map] using
    norm_sub_le (query h (project a ψ)) (query h' (project a ψ))

/-- Sum of the reference path's projected norms just before its queries. -/
def exposure (h : X → Word w) :
    List (Ket X W w ≃ₗᵢ[ℂ] Ket X W w) → Ket X W w → X → ℝ
  | [], _, _ => 0
  | U :: us, ψ, a => Real.sqrt (addressMass a (U ψ)) + exposure h us (query h (U ψ)) a

private theorem run_dist (h : X → Word w) (gates : List (Ket X W w ≃ₗᵢ[ℂ] Ket X W w))
    (ψ φ : Ket X W w) : dist (run h gates ψ) (run h gates φ) = dist ψ φ := by
  induction gates generalizing ψ φ with
  | nil => rfl
  | cons U us ih =>
    change dist (run h us (query h (U ψ))) (run h us (query h (U φ))) = _
    rw [ih, LinearIsometryEquiv.dist_map, LinearIsometryEquiv.dist_map]

theorem run_diff_le (a : X) (h h' : X → Word w) (agree : ∀ x, x ≠ a → h x = h' x)
    (gates : List (Ket X W w ≃ₗᵢ[ℂ] Ket X W w)) (ψ : Ket X W w) :
    ‖run h gates ψ - run h' gates ψ‖ ≤ 2 * exposure h gates ψ a := by
  induction gates generalizing ψ with
  | nil => simp [run, exposure]
  | cons U us ih =>
    change ‖run h us (query h (U ψ)) - run h' us (query h' (U ψ))‖ ≤
      2 * (Real.sqrt (addressMass a (U ψ)) + exposure h us (query h (U ψ)) a)
    have triangle := dist_triangle (run h us (query h (U ψ))) (run h' us (query h (U ψ)))
      (run h' us (query h' (U ψ)))
    rw [run_dist] at triangle
    simp only [dist_eq_norm] at triangle
    linarith [ih (query h (U ψ)), query_diff_le a h h' agree (U ψ)]

end
end Frodo.Security.QuantumHybrid

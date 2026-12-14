import SecurityProofs.Quantum.GHS5.Theorem5

/-! The original minimum-form statements of Theorem 5. The joint cost
is always smaller or equal, so both follow from the direct bounds in
`Theorem5` without any case split on the salt space. -/
namespace Frodo.Security.GHS5
open scoped Classical
noncomputable section

variable {PK SK M R C S K Z : Type} {u c : ℕ}
  [Fintype R] [Nonempty R] [Fintype M] [Nonempty M] [Fintype PK]
  [Fintype S] [Fintype Z] [LinearOrder (PK × M × S)]
  [Fintype SK] [Fintype C] [Fintype K] [Nonempty S] [Nonempty K]

/-- Arbitrary salt space and key distribution, with exclusion by public key. -/
theorem joint_general (P : STU.Base PK SK C M R) (keys : PMF (Keys u PK SK)) (z : R)
    (A : Adversary u c PK M R C S K Z) (g h d : ℕ) (cap : A.Bounded g h d)
    (ε : ℝ) (lo : 0 ≤ ε) (hi : ε ≤ 1) (spread : SpreadOn P keys ε) :
    cca P keys z A true ≤ cpa P.enc keys z A.toCPA + findFailure P keys z A +
      min (price ε g d (tau u c S)) (jointPrice ε g d (tau u c S)) := by
  rw [min_eq_right (jointPrice_le ε g d (tau u c S) (by unfold tau; positivity))]
  exact joint_bound P keys z A g h d cap ε lo hi spread

/-- Per-user exclusion with the same screening of repeated public keys. -/
theorem joint_general_user (P : STU.Base PK SK C M R) (keys : PMF (Keys u PK SK)) (z : R)
    (A : Adversary u c PK M R C S K Z) (g h d : ℕ) (cap : A.Bounded g h d)
    (ε : ℝ) (lo : 0 ≤ ε) (hi : ε ≤ 1) (spread : SpreadOn P keys ε) :
    cca P keys z A false ≤ cpa P.enc keys z A.screen.toCPA + findFailure P keys z A.screen +
      min (price ε g d (tau u c S)) (jointPrice ε g d (tau u c S)) + collision keys / 2 := by
  rw [min_eq_right (jointPrice_le ε g d (tau u c S) (by unfold tau; positivity))]
  exact joint_bound_user P keys z A g h d cap ε lo hi spread

end
end Frodo.Security.GHS5

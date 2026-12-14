import SecurityProofs.Quantum.RewindCell

/-! Distance accounting for a single compressed oracle cell, retaining the
squared norms of the two incoming branches separately. -/
namespace Frodo.Security.QuantumPuncture.Rewind.Online
open QuantumExtract Finset CellRead
noncomputable section
variable {R : Type} [Fintype R] [Nonempty R]

/-- The response is a classical record, so branch distances add in squares.
No lower bound on the mass of either incoming state is needed. -/
theorem local_loss (z : R) (v w : Cell R) (small : weight R ≤ 1/2) :
    (∑ r, ‖substitute r v - honest z r w‖^2) ≤
      ‖v-w‖^2 + 2*weight R^2*‖v‖^2 + 3*weight R^2*‖w‖^2 +
        5/2*‖occupied v‖^2 + 3/2*‖occupied w‖^2 := by
  have cross : (1+weight R)*‖occupied v‖*‖occupied w‖ ≤
      3/4*(‖occupied v‖^2 + ‖occupied w‖^2) := by
    have h : 0 ≤ 1 + weight R := add_nonneg zero_le_one CellRead.nonneg
    linarith only [mul_nonneg h (sq_nonneg (‖occupied v‖ - ‖occupied w‖)),
      mul_nonneg (sub_nonneg.mpr small)
        (add_nonneg (sq_nonneg ‖occupied v‖) (sq_nonneg ‖occupied w‖))]
  have loss := cell z v w small
  unfold overlap at loss
  simp only [norm_sub_sq (𝕜:=ℂ), sum_add_distrib, sum_sub_distrib,
    ← mul_sum, substitute_norm, honest_norm, show ∀ z : ℂ, RCLike.re z = z.re from fun _ => rfl]
  linarith only [loss, cross, sq_nonneg (weight R*‖v‖ - weight R*‖w‖),
    sq_nonneg (‖occupied v‖ - weight R*‖w‖)]

end
end Frodo.Security.QuantumPuncture.Rewind.Online

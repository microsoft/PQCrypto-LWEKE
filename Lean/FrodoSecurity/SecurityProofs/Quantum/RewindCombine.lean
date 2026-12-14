import SecurityProofs.Quantum.RewindTree

/-! The centered decision estimate is additive over branches, including
branches with zero mass, and stable under averaging over fresh addresses. -/
namespace Frodo.Security.QuantumPuncture.Rewind.Online
open QuantumChallengeCell Finset
open scoped Classical
noncomputable section

private theorem sum_over {B : Type} (s : Finset B) (d l r : ℝ) (hd : 0 ≤ d)
    (P Q V W L : B → ℝ)
    (bound : ∀ i ∈ s, d * |(2*P i - V i) - (2*Q i - W i)| ≤ L i + l*V i + r*W i) :
    d * |(2*(∑ i ∈ s, P i) - (∑ i ∈ s, V i)) - (2*(∑ i ∈ s, Q i) - (∑ i ∈ s, W i))| ≤
      (∑ i ∈ s, L i) + l*(∑ i ∈ s, V i) + r*(∑ i ∈ s, W i) := by
  simp only [mul_sum, ← sum_sub_distrib, ← sum_add_distrib]
  apply (mul_le_mul_of_nonneg_left (abs_sum_le_sum_abs ..) hd).trans
  rw [mul_sum]
  exact sum_le_sum bound

theorem sum_centered {B : Type} [Fintype B] (d l r : ℝ) (hd : 0 ≤ d) (P Q V W L : B → ℝ)
    (bound : ∀ i, d*|(2*P i-V i)-(2*Q i-W i)| ≤ L i + l * V i + r * W i) :
    d*|(2*(∑ i, P i)-(∑ i, V i))-(2*(∑ i, Q i)-(∑ i, W i))| ≤
      (∑ i, L i) + l*(∑ i, V i) + r*(∑ i, W i) :=
  sum_over univ d l r hd P Q V W L (fun i _ => bound i)

theorem avg_centered {A : Type} (s : Finset A) (hs : s.Nonempty)
    (d l r V W : ℝ) (hd : 0 ≤ d) (P Q L : A → ℝ)
    (bound : ∀ i ∈ s, d*|(2*P i-V)-(2*Q i-W)| ≤ L i + l * V + r * W) :
    d*|(2*((∑ i ∈ s, P i)/s.card)-V)-(2*((∑ i ∈ s, Q i)/s.card)-W)| ≤
      ((∑ i ∈ s, L i)/s.card) + l*V + r*W := by
  have pos : 0 < (s.card : ℝ) := by exact_mod_cast card_pos.mpr hs
  have h := sum_over s d l r hd P Q (fun _ => V) (fun _ => W) L bound
  simp only [sum_const,nsmul_eq_mul] at h
  have k := div_le_div_of_nonneg_right h pos.le
  rw [mul_div_assoc, ← abs_of_pos pos, ← abs_div] at k
  rw [abs_of_pos pos] at k
  simpa only [sub_div, add_div, mul_div_assoc, mul_div_cancel_left₀ _ pos.ne'] using k

variable {J PK A R Z X : Type} [Fintype J] [Fintype PK] [Fintype A] [Fintype R]
  [Nonempty R] [Fintype Z] [Fintype X] {q N : ℕ}

attribute [local instance 2000] Classical.typeDecidableEq

omit [Nonempty R] in
theorem combine_split (p : Z → Option J) (v w : State (Space Z PK A R))
    (P Q : Option J → ℝ) (d a b : ℝ) (hd : 0 ≤ d)
    (ih : ∀ j, d * |(2 * P j - ‖project p j v‖^2) - (2 * Q j - ‖project p j w‖^2)| ≤
      ‖project p j v - project p j w‖^2 + a * ‖project p j v‖^2 + b * ‖project p j w‖^2) :
    d * |(2*(∑ j, P j) - ‖v‖^2) - (2*(∑ j, Q j) - ‖w‖^2)| ≤
      ‖v-w‖^2 + a*‖v‖^2 + b*‖w‖^2 := by
  have h := sum_centered d a b hd P Q (fun j => ‖project p j v‖^2)
    (fun j => ‖project p j w‖^2) (fun j => ‖project p j v - project p j w‖^2) ih
  simpa only [project, part_dist, part_mass] using h

theorem combine_ask (a : A ↪ X) (D : Finset X) (z : R) (v w : State (Z × DB X R))
    (P Q : A → R → ℝ) (d c e : ℝ) (hd : 0 ≤ d)
    (sv : Sparse.supported D q v) (sw : Sparse.supported D q w)
    (prior : D.card < N) (fit : N ≤ Fintype.card A) (small : CellRead.weight R ≤ 1/2)
    (ih : ∀ j ∈ Sparse.available a D, ∀ r,
      d * |(2*P j r - ‖sampleFrame (a j) r v‖^2) - (2*Q j r - ‖honest (a j) z r w‖^2)| ≤
        ‖sampleFrame (a j) r v - honest (a j) z r w‖^2 +
        c*‖sampleFrame (a j) r v‖^2 + e*‖honest (a j) z r w‖^2) :
    d * |(2*((∑ j ∈ Sparse.available a D, ∑ r, P j r)/(Sparse.available a D).card) - ‖v‖^2) -
        (2*((∑ j ∈ Sparse.available a D, ∑ r, Q j r)/(Sparse.available a D).card) - ‖w‖^2)| ≤
      ‖v-w‖^2 + (c + alpha R q N (Fintype.card A))*‖v‖^2 +
        (e + beta R q N (Fintype.card A))*‖w‖^2 := by
  have pos : 0 < ((Sparse.available a D).card : ℝ) := by
    have m : (N:ℝ) ≤ Fintype.card A := by exact_mod_cast fit
    linarith only [Sparse.remaining a D prior, m]
  have ne : (Sparse.available a D).Nonempty := card_pos.mp (by exact_mod_cast pos)
  apply (avg_centered _ ne d c e (‖v‖^2) (‖w‖^2) hd (fun j => ∑ r, P j r)
    (fun j => ∑ r, Q j r) (fun j => ∑ r, ‖sampleFrame (a j) r v - honest (a j) z r w‖^2) ?_).trans
  · calc
      _ ≤ ‖v-w‖^2 + alpha R q N (Fintype.card A) * ‖v‖^2 +
          beta R q N (Fintype.card A) * ‖w‖^2 + c * ‖v‖^2 + e * ‖w‖^2 :=
        add_le_add (add_le_add (one_loss a D z v w sv sw prior fit small) le_rfl) le_rfl
      _ = _ := by ring
  · intro j hj
    have h := sum_centered d c e hd (P j) (Q j) (fun r => ‖sampleFrame (a j) r v‖^2)
      (fun r => ‖honest (a j) z r w‖^2)
      (fun r => ‖sampleFrame (a j) r v - honest (a j) z r w‖^2) (ih j hj)
    have hv : (∑ r, ‖sampleFrame (a j) r v‖^2) = ‖v‖^2 := sum_swap (a j) v
    have hw : (∑ r, ‖honest (a j) z r w‖^2) = ‖w‖^2 := sum_honest (a j) z w
    rw [hv,hw] at h
    exact h

end
end Frodo.Security.QuantumPuncture.Rewind.Online

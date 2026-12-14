import SecurityProofs.Quantum.RewindAdaptive

/-! Orthogonal splitting on a classical record and a centered decision
estimate for two subnormalized states. Centering allows each branch to
carry a different probability mass in the two executions. -/
namespace Frodo.Security.QuantumPuncture.Rewind.Online
open Finset
open scoped Classical
noncomputable section

variable {I B : Type} [Fintype I]

def part (p : I → B) (j : B) (v : State I) : State I :=
  (WithLp.equiv 2 (I → ℂ)).symm fun i => if p i = j then v i else 0

@[simp] theorem part_apply (p : I → B) (j : B) (v : State I) (i : I) :
    part p j v i = if p i = j then v i else 0 := rfl

theorem part_id (p : I → B) (j : B) (v : State I) (h : ∀ i, p i ≠ j → v i = 0) :
    part p j v = v := by
  ext i
  rw [part_apply]
  split
  · rfl
  · exact (h i ‹_›).symm

theorem part_sub (p : I → B) (j : B) (v w : State I) :
    part p j (v-w) = part p j v - part p j w := by
  ext i
  simp only [part_apply, PiLp.sub_apply]
  split <;> simp

variable [Fintype B]

theorem part_accept (p : I → B) (E : Finset I) (v : State I) :
    ∑ j, QROM.acceptMass E (part p j v) = QROM.acceptMass E v := by
  unfold QROM.acceptMass
  rw [sum_comm]
  apply sum_congr rfl
  intro i _
  rw [sum_eq_single (p i)]
  · simp
  · intro j _ ne
    simp [Ne.symm ne]
  · simp

theorem part_mass (p : I → B) (v : State I) :
    ∑ j, ‖part p j v‖^2 = ‖v‖^2 := by
  simp only [PiLp.norm_sq_eq_of_L2]
  exact part_accept p univ v

theorem part_dist (p : I → B) (v w : State I) :
    ∑ j, ‖part p j v - part p j w‖^2 = ‖v-w‖^2 := by
  simp only [← part_sub,part_mass]

private theorem coordinate (x y : ℂ) (d : ℝ) (hd : 0 ≤ d) :
    d * |‖x‖^2 - ‖y‖^2| ≤ ‖x-y‖^2 + d^2/2 * (‖x‖^2 + ‖y‖^2) := by
  rw [sq_sub_sq, abs_mul, abs_of_nonneg (add_nonneg (norm_nonneg x) (norm_nonneg y))]
  have step := mul_le_mul_of_nonneg_left (mul_le_mul_of_nonneg_left
    (abs_norm_sub_norm_le x y) (add_nonneg (norm_nonneg x) (norm_nonneg y))) hd
  apply step.trans
  linarith only [sq_nonneg (2*‖x-y‖ - d*(‖x‖+‖y‖)),sq_nonneg (d*(‖x‖-‖y‖))]

/-- At a leaf, bound the centered decision difference without normalizing
the states. This includes zero-mass outcomes on either side. -/
theorem terminal (E : Finset I) (v w : State I) (d : ℝ) (hd : 0 ≤ d) :
    d * |(2*QROM.acceptMass E v - ‖v‖^2) - (2*QROM.acceptMass E w - ‖w‖^2)| ≤
      ‖v-w‖^2 + d^2/2 * (‖v‖^2 + ‖w‖^2) := by
  let f := fun i : I => ‖v i‖^2 - ‖w i‖^2
  have center : (2*QROM.acceptMass E v - ‖v‖^2) - (2*QROM.acceptMass E w - ‖w‖^2) =
      (∑ i ∈ E, f i) - (∑ i ∈ Eᶜ, f i) := by
    have h := sum_add_sum_compl E f
    simp only [f,sum_sub_distrib] at h
    simp only [QROM.acceptMass,PiLp.norm_sq_eq_of_L2,f,sum_sub_distrib]
    linarith only [h]
  rw [center]
  have triangle := (abs_sub _ _).trans (add_le_add
    (abs_sum_le_sum_abs f E) (abs_sum_le_sum_abs f Eᶜ))
  rw [sum_add_sum_compl] at triangle
  apply (mul_le_mul_of_nonneg_left triangle hd).trans
  rw [mul_sum]
  apply (sum_le_sum (s := univ) (fun i _ => coordinate (v i) (w i) d hd)).trans_eq
  simp only [sum_add_distrib,← mul_sum, PiLp.norm_sq_eq_of_L2, PiLp.sub_apply]

end
end Frodo.Security.QuantumPuncture.Rewind.Online

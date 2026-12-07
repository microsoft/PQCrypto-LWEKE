import SecurityProofs.Quantum.JointAddressClock
import SecurityProofs.Quantum.JointMeasuredTransport

/-! Connect the generic all-miss transport to an ordinary mark-blind address
clock. Only ordinary branch maps and local mark coverage are compared; the
actual framed world maps may be different and need not run the clock. -/
namespace Frodo.Security.QuantumParallel.Shared.AddressClock
open QROM QuantumPuncture
open scoped Classical ENNReal
noncomputable section
set_option maxRecDepth 6500
set_option maxHeartbeats 1000000
set_option linter.unusedSectionVars false

variable {I A : Type} [Fintype I] [Fintype A]

/-- An adapter at each node aligns the refined private/public branches of an
unmonitored reference. `covered` requires only that every genuine mark be
paid for by the ordinary union of printed candidates. Terminal accept sets
need not be the same: no address is read at a leaf. -/
inductive Covers (E : Finset A) : Transport.Tree I → Tree I A → Prop where
  | done (Et Ec : Finset I) : Covers E (.done Et) (.done Ec)
  | node {r : Transport.Local I} {a : Stage I A}
      {kr : r.Out → Transport.Tree I} {ka : a.Out → Tree I A}
      (index : a.prep.Outcome × a.Out ≃ r.Out)
      (same : ∀ v h o, r.ordinary v (index (h,o)) = a.ordinary h (a.prep.branch v h) o)
      (covered : ∀ v, r.mass v ≤ ∑ h, acceptMass (unionMark E (a.label h)) (a.prep.branch v h))
      (next : ∀ h o, Covers E (kr (index (h,o))) (ka o)) : Covers E (.node r kr) (.node a ka)

/-- Simple local coverage check for a reference split after private
extraction. The monitor can mark a strict subset of the candidate union. -/
theorem cover_mass (E : Finset A) (a : Stage I A) (M : a.prep.Outcome → Finset I)
    (sub : ∀ h, M h ⊆ unionMark E (a.label h)) (v : State I) :
    (∑ h, acceptMass (M h) (a.prep.branch v h)) ≤
      ∑ h, acceptMass (unionMark E (a.label h)) (a.prep.branch v h) := by
  apply Finset.sum_le_sum
  intro h _
  exact Finset.sum_le_sum_of_subset_of_nonneg (sub h) (fun _ _ _ => sq_nonneg _)

/-- Ordinary exposure is transported without requiring equality of either
world's instrument, the all-miss states, or the reference's mark label. -/
theorem transport_exposure_le (E : Finset A) (r : Transport.Tree I) (a : Tree I A)
    (ok : Covers E r a) (v : State I) : Transport.exposure r v ≤ exposure E a v := by
  induction ok generalizing v with
  | done => exact le_rfl
  | @node r a kr ka index same covered next ih =>
    simp only [Transport.exposure,exposure]
    rw [←index.sum_comp (fun o : r.Out => Transport.exposure (kr o) (r.ordinary v o)),
      Fintype.sum_prod_type,Finset.sum_add_distrib]
    apply add_le_add (covered v)
    apply Finset.sum_le_sum
    intro h _
    apply Finset.sum_le_sum
    intro o _
    rw [same v h o]
    exact ih h o _

/-- One ordinary run with one physical clock recovers from the entire
transport mark set with probability at least `hit/(4 Q)`. -/
theorem transport_recovery (E : Finset A) (r : Transport.Tree I) (a : Tree I A)
    (ok : Covers E r a) (v : State I) (unit : ‖v‖=1) (Q : ℕ) (fit : Fits a Q) (pos : 0 < Q) :
    Transport.hit r v/(4*(Q:ℝ)) ≤ ∑ x ∈ E, (recover a v unit Q fit (some x)).toReal := by
  apply recover_lower_of_hit E a v unit Q fit pos
  exact (Transport.union_bound r v).trans (mul_le_mul_of_nonneg_left
    (transport_exposure_le E r a ok v) (by norm_num))

/-- Even if the compared worlds and the local marked tests vary with the
hidden tape, one fixed ordinary address controller suffices. The local
coverage proofs may therefore vary with that tape, but `a` and `v` do not. -/
theorem transport_family_hit_le {T : Type} [Fintype T] [Nonempty T] (E : T → Finset A)
    (r : T → Transport.Tree I) (a : Tree I A) (ok : ∀ s, Covers (E s) (r s) a)
    (k den : ℕ) (den_pos : 0<den)
    (count : ∀ x, (Finset.univ.filter fun s : T => x ∈ E s).card * den ≤ k * Fintype.card T)
    (v : State I) (unit : ‖v‖=1) (Q : ℕ) (fit : Fits a Q) :
    (∑ s, Transport.hit (r s) v)/(Fintype.card T:ℝ) ≤ 4*(Q:ℝ)*k/den := by
  have pt (s : T) : Transport.hit (r s) v ≤ 4*exposure (E s) a v :=
    (Transport.union_bound (r s) v).trans (mul_le_mul_of_nonneg_left
      (transport_exposure_le (E s) (r s) a (ok s) v) (by norm_num))
  have f := family_exposure_le E k den den_pos count a v unit Q fit
  calc
    _ ≤ (∑ s, 4*exposure (E s) a v)/(Fintype.card T:ℝ) :=
      div_le_div_of_nonneg_right (Finset.sum_le_sum fun s _ => pt s) (Nat.cast_nonneg _)
    _ = 4*((∑ s, exposure (E s) a v)/(Fintype.card T:ℝ)) := by rw [←Finset.mul_sum]; ring
    _ ≤ 4*((Q:ℝ)*k/den) := mul_le_mul_of_nonneg_left f (by norm_num)
    _ = _ := by ring

end
end Frodo.Security.QuantumParallel.Shared.AddressClock

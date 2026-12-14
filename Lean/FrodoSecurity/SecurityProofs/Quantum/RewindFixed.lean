import SecurityProofs.Quantum.RewindTree
import SecurityProofs.Quantum.RewindAverage

/-! The adaptive game tree assigns a probability to either read rule.
For the swap rule one may sample all coins before the interaction.
Freshness ensures that updating a previously used coin cannot affect
the continuation. -/
namespace Frodo.Security.QuantumPuncture.Rewind.Online
open QuantumChallengeCell Finset
open private QuantumChallengeCell.amp_sq from SecurityProofs.Quantum.ChallengeFramed
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 400000
set_option maxRecDepth 5000
set_option synthInstance.maxSize 2000
set_option pp.maxSteps 350
variable {J PK A R Z : Type} [Fintype J] [Fintype PK] [Fintype A]
  [Fintype R] [Nonempty R] [Fintype Z]
attribute [local instance 2000] Classical.typeDecidableEq

theorem Tree.play_prob (T : Tree J PK A R Z) (pk : J → PK) (z : R) (b : Bool)
    (t : J → A) (v : State (Space Z PK A R)) :
    0 ≤ T.play pk z b t v ∧ T.play pk z b t v ≤ ‖v‖^2 := by
  induction T generalizing v with
  | finish E =>
    rw [play]
    refine ⟨QROM.acceptMass_nonneg .., ?_⟩
    rw [PiLp.norm_sq_eq_of_L2]
    exact sum_le_sum_of_subset_of_nonneg (subset_univ E) (fun _ _ _ => sq_nonneg _)
  | gate U tail ih =>
    rw [play]
    simpa only [LinearIsometryEquiv.norm_map] using ih (U v)
  | split p next ih =>
    rw [play]
    refine ⟨sum_nonneg (fun j _ => (ih j _).1), ?_⟩
    apply (sum_le_sum (fun j _ => (ih j (project p j v)).2)).trans_eq
    unfold project
    exact part_mass (I := Space Z PK A R) (fun i => p i.1) v
  | ask j next ih =>
    rw [play]
    let state := fun y => if b then sampleFrame (pk j,t j) y v else honest (pk j,t j) z y v
    have h (y : R) := ih (t j) y (state y)
    refine ⟨sum_nonneg (fun y _ => (h y).1), ?_⟩
    apply (sum_le_sum (fun y _ => (h y).2)).trans_eq
    cases b <;> simp only [state, Bool.false_eq_true, ↓reduceIte]
    · exact sum_honest (pk j,t j) z v
    · exact sum_swap (pk j,t j) v

private theorem project_scale (p : Z → Option J) (j : Option J) (v : State (Space Z PK A R))
    (c : ℂ) : project p j (c • v) = c • project p j v := by
  ext i
  simp only [project, part_apply, PiLp.smul_apply]
  split <;> simp

private theorem Tree.fixed_scale (T : Tree J PK A R Z) (pk : J → PK) (t : J → A) (r : J → R)
    (v : State (Space Z PK A R)) (c : ℂ) :
    T.fixed pk t r (c • v) = ‖c‖^2 * T.fixed pk t r v := by
  induction T generalizing v with
  | finish E =>
    simp only [fixed, QROM.acceptMass, PiLp.smul_apply, norm_smul, mul_pow, mul_sum]
  | gate U tail ih => rw [fixed, fixed, map_smul, ih]
  | split p next ih => simp only [fixed, project_scale, ih, mul_sum]
  | ask j next ih => rw [fixed, fixed, LinearIsometryEquiv.map_smul, ih]

variable {cap q : ℕ} {D : Finset J} {T : Tree J PK A R Z}

private theorem Tree.fixed_agree (safe : Safe cap D q T) (pk : J → PK) (t : J → A)
    (v : State (Space Z PK A R)) (r s : J → R) (same : ∀ j ∉ D, r j = s j) :
    T.fixed pk t r v = T.fixed pk t s v := by
  induction safe generalizing v with
  | finish => rfl
  | gate preserve rest ih => rw [fixed, fixed, ih _ same]
  | split rest ih =>
    rw [fixed, fixed]
    exact sum_congr rfl fun j _ => ih j _ same
  | @ask D q j next new budget rest ih =>
    rw [fixed, fixed, same j new]
    apply ih
    exact fun i hi => same i fun h => hi (mem_insert_of_mem h)

/-- An independent coin for each request is equivalent to averaging a
fixed swap script over a uniform tape, even for adaptive slot choices. -/
theorem Tree.presample (safe : Safe cap D q T) (pk : J → PK) (z : R)
    (t : J → A) (v : State (Space Z PK A R)) :
    (∑ r : J → R, T.fixed pk t r v) / Fintype.card (J → R) = T.play pk z true t v := by
  induction safe generalizing v with
  | finish =>
    have nz : (Fintype.card (J → R) : ℝ) ≠ 0 := by exact_mod_cast Fintype.card_ne_zero
    rw [play]
    simp only [fixed, sum_const, card_univ, nsmul_eq_mul, mul_div_cancel_left₀ _ nz]
  | gate preserve rest ih => rw [play]; simp only [fixed, ih]
  | split rest ih =>
    simp only [play, fixed]
    rw [sum_comm, sum_div]
    exact sum_congr rfl fun j _ => ih j _
  | @ask D q j next new budget rest ih =>
    rw [refresh j (fun r => (Tree.ask j next).fixed pk t r v), play, sum_div]
    apply sum_congr rfl
    intro y _
    have eq (r : J → R) : (Tree.ask j next).fixed pk t (Function.update r j y) v =
        (next (t j) y).fixed pk t r (frame (pk j,t j) y v) := by
      rw [fixed,Function.update_self]
      apply fixed_agree (rest (t j) y)
      intro i hi
      rw [Function.update_of_ne (show i ≠ j from fun e => hi (mem_insert.mpr (.inl e)))]
    simp only [eq, ite_true, ← ih, sampleFrame, fixed_scale, QuantumChallengeCell.amp_sq, ← mul_sum]
    ring

end
end Frodo.Security.QuantumPuncture.Rewind.Online

import SecurityProofs.Quantum.ExtractSpectral
import SecurityProofs.Quantum.ExtractMarked

/-! Marked answers after extracting a matching address and decompressing the
whole oracle. Each successful extraction places its input on one orthogonal
address branch. Global marks can therefore be charged before extraction. -/
namespace Frodo.Security.QuantumExtract.SelectedMarked
open QuantumPuncture MarkedDB Spectral
open scoped Classical
noncomputable section
variable {X Y Z : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z]
set_option linter.unusedSectionVars false

/-- Squared mass of a marked ordinary oracle answer at the selected address. -/
def selectedMass (xs : List X) (S : Z → X → Finset Y) (B : X → Finset Y)
    (v : Amplitudes X Y Z) : ℝ :=
  ∑ z, ∑ x, ∑ db, if inFiber (B x) (db x) then ‖basisChange xs (chosen S v x) db z‖^2 else 0

def markedAmplitudes (B : X → Finset Y) (v : Amplitudes X Y Z) : Amplitudes X Y Z :=
  fun db z => if marked B db then v db z else 0

private def selectedWorld (S : Z → X → Finset Y) (v : Amplitudes X Y Z) : V X Y Z :=
  (WithLp.equiv 2 _).symm fun b => (WithLp.equiv 2 _).symm fun z => chosenCell S v b z

private theorem selected_norm (S : Z → X → Finset Y) (v : Amplitudes X Y Z) :
    ‖selectedWorld S v‖^2 = selectedWeight S v := by
  rw [←selected_weight,PiLp.norm_sq_eq_of_L2 (fun _ : Block X Y => Joint Y Z),Finset.sum_comm]
  apply Finset.sum_congr rfl
  intro b _
  exact PiLp.norm_sq_eq_of_L2 (fun _ : Z => Cell Y) (selectedWorld S v b)

private theorem selected_mask (S : Z → X → Finset Y) (B : X → Finset Y) (v : Amplitudes X Y Z) :
    mask B (selectedWorld S v) = selectedWorld S (markedAmplitudes B v) := by
  ext b z o
  rw [mask_apply]
  by_cases mark : marked B (table b o) <;> by_cases sel : extraction (S z) (table b o) = some b.1 <;>
    simp [selectedWorld,markedAmplitudes,chosenCell,chosen,mark,sel]

private theorem finish_mass (xs : List X) (nd : xs.Nodup) (complete : ∀ x, x ∈ xs)
    (S : Z → X → Finset Y) (B : X → Finset Y) (v : Amplitudes X Y Z) :
    selectedMass xs S B v = ‖finish B (selectedWorld S v)‖^2 := by
  unfold selectedMass
  simp_rw [hit_marginal xs nd _ (complete _)]
  rw [PiLp.norm_sq_eq_of_L2 (fun _ : Block X Y => Joint Y Z)]
  simp_rw [PiLp.norm_sq_eq_of_L2 (fun _ : Z => Cell Y)]
  conv_rhs => rw [Finset.sum_comm]
  apply Finset.sum_congr rfl
  intro z _
  rw [Fintype.sum_sigma]
  apply Finset.sum_congr rfl
  intro x _
  apply Finset.sum_congr rfl
  intro r _
  simp only [verifyCell,LinearIsometryEquiv.norm_map]
  rfl

/-- Verification after extracting a matching address can detect a mark
already present anywhere in the compressed table, plus the growth caused
by one addressed decompression. -/
theorem selected_growth (xs : List X) (nd : xs.Nodup) (complete : ∀ x, x ∈ xs)
    (S : Z → X → Finset Y) (B : X → Finset Y) (ε : ℝ)
    (cap : ∀ x, (B x).card / (Fintype.card Y : ℝ) ≤ ε) (v : Amplitudes X Y Z) :
    selectedMass xs S B v ≤
      (Real.sqrt (bornWeight (markedAmplitudes B v)) +
        Real.sqrt 2*Real.sqrt ε*Real.sqrt (bornWeight v))^2 := by
  have bound (w : Amplitudes X Y Z) : ‖selectedWorld S w‖ ≤ Real.sqrt (bornWeight w) := by
    rw [←Real.sqrt_sq (norm_nonneg (selectedWorld S w)),selected_norm]
    exact Real.sqrt_le_sqrt (selected_le_born S w)
  rw [finish_mass xs nd complete]
  apply pow_le_pow_left₀ (norm_nonneg _) _ 2
  apply (finish_growth B ε cap _).trans
  rw [selected_mask]
  exact add_le_add (bound _) (mul_le_mul_of_nonneg_left (bound _) (by positivity))

/-- Expose the addressed workspace of a compressed-oracle execution as
the visible coordinate of its full-table amplitudes. -/
def amplitudes (v : V X Y Z) : Amplitudes X Y (X × Z) := fun db w => view v db w

theorem amplitudes_weight (v : V X Y Z) : bornWeight (amplitudes v) = ‖v‖^2 := by
  rw [bornWeight,←regroup,Finset.sum_comm]
  apply Finset.sum_congr rfl
  intro db _
  exact (PiLp.norm_sq_eq_of_L2 (fun _ : X × Z => ℂ) (view v db)).symm

theorem amplitudes_mask (B : X → Finset Y) (v : V X Y Z) :
    markedAmplitudes B (amplitudes v) = amplitudes (mask B v) := by
  funext db w
  simp only [markedAmplitudes,amplitudes,view_mask]
  split <;> rfl

/-- A matching address can be extracted from the final compressed state.
The ordinary value at that address obeys the same query bound as a final
verification, including when the visible history controls the extraction. -/
theorem selected_run_failure (xs : List X) (nd : xs.Nodup) (complete : ∀ x, x ∈ xs)
    (S : X × Z → X → Finset Y) (B : X → Finset Y) (ε : ℝ) (hn : 0 ≤ ε)
    (cap : ∀ x, (B x).card / (Fintype.card Y : ℝ) ≤ ε)
    (ops : List (Op X Y Z)) (ψ : State (X × Z)) (unit : ‖ψ‖=1) :
    selectedMass xs S B (amplitudes (run ops (initial ψ))) ≤ 2*(2*(queryCount ops:ℝ)+1)^2*ε := by
  apply (selected_growth xs nd complete S B ε cap _).trans
  rw [amplitudes_mask,amplitudes_weight,amplitudes_weight,Real.sqrt_sq (norm_nonneg _),
    Real.sqrt_sq (norm_nonneg _),run_norm,initial_norm,unit,mul_one]
  have growth := run_growth B ε cap ops (initial ψ)
  rw [initial_mark,initial_norm,unit,mul_one,zero_add] at growth
  have total : ‖mask B (run ops (initial ψ))‖ + Real.sqrt 2 * Real.sqrt ε ≤
      (2*(queryCount ops:ℝ)+1)*Real.sqrt 2*Real.sqrt ε := by linarith only [growth]
  apply (pow_le_pow_left₀ (by positivity) total 2).trans_eq
  rw [mul_pow,mul_pow,Real.sq_sqrt hn,Real.sq_sqrt (by norm_num : (0:ℝ) ≤ 2)]
  ring

end
end Frodo.Security.QuantumExtract.SelectedMarked
